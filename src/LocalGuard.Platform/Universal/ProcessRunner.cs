using System.Buffers;
using System.Diagnostics;
using System.Text;

namespace LocalGuard.Platform.Universal;

public sealed record ProcessRunResult(bool Started, int ExitCode, string StdOut, string StdErr, bool TimedOut);

public static class ProcessRunner
{
    private const int MaxRetainedOutputChars = 2_097_152;
    private static readonly SearchValues<char> CmdMetacharacters = SearchValues.Create("&|<>^%!\"\r\n");

    public static bool CommandExists(string command) => ResolveExecutable(command) is not null;

    public static bool ContainsCmdMetacharacters(string? value) =>
        !string.IsNullOrEmpty(value) && value.AsSpan().IndexOfAny(CmdMetacharacters) >= 0;

    public static async Task<ProcessRunResult> RunAsync(
        string fileName,
        IEnumerable<string> arguments,
        int timeoutMs = 20000,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return new ProcessRunResult(false, -1, string.Empty, "Executable filename was empty.", false);
        }

        if (timeoutMs <= 0)
        {
            return new ProcessRunResult(false, -1, string.Empty, $"Timeout must be positive (received {timeoutMs} ms).", false);
        }

        var resolved = ResolveExecutable(fileName);
        if (resolved is null)
        {
            return new ProcessRunResult(false, -1, string.Empty, $"{fileName} not found.", false);
        }

        var argList = arguments.ToList();

        // Mitigate Windows "BatBadBut" (CVE-2024-24576 / CWE-78): .cmd/.bat spawns cmd.exe implicitly under CreateProcess
        if (OperatingSystem.IsWindows() &&
            (resolved.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) ||
             resolved.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)))
        {
            foreach (var arg in argList)
            {
                if (ContainsCmdMetacharacters(arg))
                {
                    return new ProcessRunResult(
                        false,
                        -1,
                        string.Empty,
                        $"Rejected argument for Windows batch wrapper '{Path.GetFileName(resolved)}' due to disallowed cmd.exe metacharacters.",
                        false);
                }
            }
        }

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = resolved,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };

        foreach (var arg in argList)
        {
            process.StartInfo.ArgumentList.Add(arg);
        }

        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        var stdoutTruncated = false;
        var stderrTruncated = false;
        var sync = new Lock();
        var outEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) { outEof.TrySetResult(true); return; }
            lock (sync)
            {
                if (!stdoutTruncated)
                {
                    if (stdout.Length + e.Data.Length + 2 <= MaxRetainedOutputChars)
                    {
                        stdout.AppendLine(e.Data);
                    }
                    else
                    {
                        stdout.AppendLine("[output truncated]");
                        stdoutTruncated = true;
                    }
                }
            }
        };

        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) { errEof.TrySetResult(true); return; }
            lock (sync)
            {
                if (!stderrTruncated)
                {
                    if (stderr.Length + e.Data.Length + 2 <= MaxRetainedOutputChars)
                    {
                        stderr.AppendLine(e.Data);
                    }
                    else
                    {
                        stderr.AppendLine("[output truncated]");
                        stderrTruncated = true;
                    }
                }
            }
        };

        var started = false;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        try
        {
            started = process.Start();
            if (!started)
            {
                return new ProcessRunResult(false, -1, string.Empty, "Failed to start process.", false);
            }

            try { process.StandardInput.Close(); } catch { /* Non-fatal if stream already closed */ }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            try
            {
                await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
                // Wait boundedly for stdout/stderr EOF so detached grandchildren cannot deadlock WaitForExit()
                await Task.WhenAny(Task.WhenAll(outEof.Task, errEof.Task), Task.Delay(2000, CancellationToken.None)).ConfigureAwait(false);

                string outText, errText;
                lock (sync)
                {
                    outText = stdout.ToString();
                    errText = stderr.ToString();
                }

                return new ProcessRunResult(true, process.ExitCode, outText, errText, false);
            }
            catch (OperationCanceledException)
            {
                TryKillTreeAndDrain(process);

                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                string outText, errText;
                lock (sync)
                {
                    outText = stdout.ToString();
                    errText = stderr.ToString();
                }

                return new ProcessRunResult(true, -1, outText, errText, true);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (started) TryKillTreeAndDrain(process);
            throw;
        }
        catch (Exception ex)
        {
            if (started) TryKillTreeAndDrain(process);
            return new ProcessRunResult(false, -1, string.Empty, ex.Message, false);
        }
    }

    private static void TryKillTreeAndDrain(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Process may have exited concurrently
        }

        try { process.WaitForExit(2000); } catch { /* Bounded cleanup wait */ }
        try { process.CancelOutputRead(); } catch { /* Cleanup */ }
        try { process.CancelErrorRead(); } catch { /* Cleanup */ }
    }

    public static string? ResolveExecutable(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return null;
        }

        if (Path.IsPathFullyQualified(fileName) && IsExecutableFile(fileName))
        {
            return fileName;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        var sep = OperatingSystem.IsWindows() ? ';' : ':';
        var hasExt = Path.HasExtension(fileName);
        var extensions = OperatingSystem.IsWindows()
            ? (hasExt ? [string.Empty] : new[] { ".exe", ".cmd", ".bat" })
            : new[] { string.Empty };

        foreach (var dir in pathEnv.Split(sep, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var clean = dir.Trim('"');
            if (!Path.IsPathFullyQualified(clean))
            {
                continue; // Reject relative PATH entries such as "." (CWE-426)
            }

            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(clean, fileName + ext);
                if (IsExecutableFile(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    private static bool IsExecutableFile(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                var mode = File.GetUnixFileMode(path);
                return (mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != UnixFileMode.None;
            }
            catch
            {
                return false;
            }
        }

        return true;
    }
}
