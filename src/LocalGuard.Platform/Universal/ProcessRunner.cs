using System.Buffers;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Security;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Universal;

public sealed record ProcessRunResult(bool Started, int ExitCode, string StdOut, string StdErr, bool TimedOut);

public static partial class ProcessRunner
{
    private const int MaxRetainedOutputChars = 2_097_152;
    private static readonly SearchValues<char> CmdMetacharacters = SearchValues.Create("&|<>^%!\"\r\n");

    /// <summary>Says in a few words how a command ended, with the last line it printed as an error.</summary>
    public static string Describe(ProcessRunResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (!result.Started) return result.StdErr.Trim();
        if (result.TimedOut) return "it did not answer in time";
        if (InstallerExitCodes.Explain(result.ExitCode) is { } reason) return reason;
        var lastLine = result.StdErr.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
        lastLine = lastLine?.TrimStart([.. lastLine.TakeWhile(c => c > 127 && !char.IsLetterOrDigit(c)), ' ']); // some tools draw arrows and boxes
        return string.IsNullOrEmpty(lastLine) ? $"exit code {result.ExitCode}" : $"exit code {result.ExitCode}: {SecretRedactor.Redact(lastLine)}";
    }

    public static bool CommandExists(string command) => ResolveExecutable(command) is not null;

    /// <summary>A program sees the search path from the moment it started. This adds the folders that installers have entered since then.</summary>
    public static void PickUpNewPathFolders()
    {
        if (!OperatingSystem.IsWindows()) return;
        var known = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var added = new[] { EnvironmentVariableTarget.Machine, EnvironmentVariableTarget.User }
            .SelectMany(t => (Environment.GetEnvironmentVariable("PATH", t) ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Except(known, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (added.Count > 0) Environment.SetEnvironmentVariable("PATH", string.Join(';', known.Concat(added)));
    }

    public static bool ContainsCmdMetacharacters(string? value) =>
        !string.IsNullOrEmpty(value) && value.AsSpan().IndexOfAny(CmdMetacharacters) >= 0;

    /// <summary>Runs a program and records in the log what was run, how it ended and how long it took.</summary>
    public static async Task<ProcessRunResult> RunAsync(
        string fileName,
        IEnumerable<string> arguments,
        int timeoutMs = 20000,
        CancellationToken cancellationToken = default)
    {
        var list = arguments as IReadOnlyList<string> ?? [.. arguments];
        var clock = Stopwatch.StartNew();
        try
        {
            var result = await RunCoreAsync(fileName, list, timeoutMs, cancellationToken).ConfigureAwait(false);
            Record(fileName, list, clock.ElapsedMilliseconds, result);
            return result;
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Log(new LogEvent(LogLevel.Warn, "command", "Command", $"{Name(fileName, list)}: stopped by the user") { Outcome = "Cancelled", DurationMs = clock.ElapsedMilliseconds });
            throw;
        }
    }

    private static void Record(string fileName, IReadOnlyList<string> arguments, long elapsedMs, ProcessRunResult result)
    {
        var succeeded = result is { Started: true, TimedOut: false, ExitCode: 0 };
        RunContext.Log.Log(new LogEvent(succeeded ? LogLevel.Info : LogLevel.Warn, "command", "Command", $"{Name(fileName, arguments)}: {(succeeded ? "exit code 0" : Describe(result))}")
        {
            Outcome = !result.Started ? "NotStarted" : result.TimedOut ? "TimedOut" : $"Exit{result.ExitCode}",
            DurationMs = elapsedMs
        });
    }

    private static string Name(string fileName, IReadOnlyList<string> arguments)
    {
        var text = $"{Path.GetFileName(fileName)} {string.Join(' ', arguments)}".Trim();
        return text.Length <= 400 ? text : $"{text[..400]}… ({text.Length} characters)";
    }

    private static async Task<ProcessRunResult> RunCoreAsync(
        string fileName,
        IReadOnlyList<string> argList,
        int timeoutMs,
        CancellationToken cancellationToken)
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
                StandardOutputEncoding = ToolOutputEncoding.Create(),
                StandardErrorEncoding = ToolOutputEncoding.Create()
            }
        };

        process.StartInfo.Environment["WSL_UTF8"] = "1"; // without this, WSL answers in UTF-16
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

            try { process.StandardInput.Close(); }
            catch (IOException) { /* Quiet: the program already closed it */ }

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

                return new ProcessRunResult(true, process.ExitCode, WithoutColours(outText), WithoutColours(errText), false);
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

                return new ProcessRunResult(true, -1, WithoutColours(outText), WithoutColours(errText), true);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (started) TryKillTreeAndDrain(process);
            throw;
        }
        catch (Exception ex)
        {
            // Quiet: the caller writes the failed command to the log
            if (started) TryKillTreeAndDrain(process);
            return new ProcessRunResult(false, -1, string.Empty, ex.Message, false);
        }
    }

    /// <summary>Some programs colour their answers even when nobody sees them, and the colour codes then stand in the middle of names and versions.</summary>
    internal static string WithoutColours(string text) => text.Contains('\u001b', StringComparison.Ordinal) ? ColourCodeRegex().Replace(text, string.Empty) : text;

    [GeneratedRegex(@"\x1b\[[0-9;?]*[A-Za-z]", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 2000)]
    private static partial Regex ColourCodeRegex();

    private static void TryKillTreeAndDrain(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            RunContext.Log.Info("Command", $"A stopped program may still be running: {ex.Message}");
        }

        try
        {
            process.WaitForExit(2000);
            process.CancelOutputRead();
            process.CancelErrorRead();
        }
        catch (InvalidOperationException)
        {
            // Quiet: its output was not being read any more
        }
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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                RunContext.Log.Info("Command", $"{path} cannot be run: {ex.Message}");
                return false;
            }
        }

        return !StorePlaceholder.Is(path);
    }
}
