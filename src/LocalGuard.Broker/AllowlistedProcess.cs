using System.Diagnostics;
using System.Globalization;
using System.Text;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Broker;

/// <summary>Runs one fixed command: passes its output on without secrets, stops it at the time limit or when cancelled, and tells how it ended.</summary>
internal static class AllowlistedProcess
{
    private const int MaxRetainedOutputChars = 1_048_576;
    private const int MaxLineChars = 16_384; // LocalGuard refuses messages that are far too long

    public static async Task<BrokerResult> RunAllowlistedProcessAsync(
        string file,
        string[] args,
        BrokerActionId action,
        IReadOnlyDictionary<string, string>? extraEnv,
        Action<string>? onLine,
        CancellationToken ct)
    {
        var psi = ElevatedProcess.StartInfo(file, args);
        if (extraEnv is not null)
        {
            foreach (var kv in extraEnv)
            {
                psi.Environment[kv.Key] = kv.Value;
            }
        }

        var startedLocal = DateTime.Now;
        var output = new StringBuilder();
        var truncated = false;
        var sync = new object();
        var outEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        void HandleLine(string? line)
        {
            if (line is null) return;
            var clean = SecretRedactor.Redact(line);
            lock (sync)
            {
                if (!truncated)
                {
                    if (output.Length + clean.Length + 2 <= MaxRetainedOutputChars)
                    {
                        output.AppendLine(clean);
                    }
                    else
                    {
                        output.AppendLine("[output truncated]");
                        truncated = true;
                    }
                }
            }
            onLine?.Invoke(clean.Length <= MaxLineChars ? clean : clean[..MaxLineChars] + "…");
        }

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new BrokerResult
                {
                    Succeeded = false,
                    ExitCode = 4,
                    Summary = $"Failed to start {file}.",
                    RedactedOutput = string.Empty
                };
            }

            try { proc.StandardInput.Close(); }
            catch (IOException) { /* Quiet: the program already closed it */ }

            proc.OutputDataReceived += (_, e) =>
            {
                if (e.Data is null) { outEof.TrySetResult(true); return; }
                HandleLine(e.Data);
            };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is null) { errEof.TrySetResult(true); return; }
                HandleLine(e.Data);
            };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(ElevatedProcess.TimeLimit(action));

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                // Wait boundedly for stdout/stderr EOF so detached grandchildren do not deadlock WaitForExit()
                await Task.WhenAny(Task.WhenAll(outEof.Task, errEof.Task), Task.Delay(2000, CancellationToken.None)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException) { HandleLine($"The program could not be stopped: {ex.Message}"); }
                try
                {
                    using var cleanupCts = new CancellationTokenSource(2000);
                    await proc.WaitForExitAsync(cleanupCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { HandleLine("The program was still running 2 seconds after it was told to stop."); }
                try
                {
                    proc.CancelOutputRead();
                    proc.CancelErrorRead();
                }
                catch (InvalidOperationException) { /* Quiet: its output was not being read any more */ }

                string snapshot;
                lock (sync) snapshot = output.ToString();

                var wasUserCancel = ct.IsCancellationRequested;
                return new BrokerResult
                {
                    Succeeded = false,
                    ExitCode = wasUserCancel ? 1223 : 1460,
                    Summary = wasUserCancel
                        ? $"{action} cancelled by user."
                        : $"It was not done after {ElevatedProcess.TimeLimit(action).TotalMinutes.ToString(CultureInfo.InvariantCulture)} minutes and was stopped.",
                    RedactedOutput = snapshot
                };
            }

            string redacted;
            lock (sync) redacted = output.ToString();

            var judged = ElevatedProcess.Judge(action, proc.ExitCode, ElevatedProcess.IsRestartPending());
            var (succeeded, summary) = WindowsRepairFindings.Refine(action, judged, startedLocal, redacted, WindowsRepairFindings.ReadWindowsLog);
            return new BrokerResult { Succeeded = succeeded, ExitCode = proc.ExitCode, Summary = summary, RedactedOutput = redacted };
        }
        catch (Exception ex)
        {
            var redacted = SecretRedactor.Redact(ex.Message);
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 5,
                Summary = $"Execution error: {redacted}",
                RedactedOutput = redacted
            };
        }
    }
}
