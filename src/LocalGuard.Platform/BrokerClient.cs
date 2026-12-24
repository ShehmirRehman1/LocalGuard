using LocalGuard.Core.Guide;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Platform;

public sealed partial class BrokerClient : IBrokerClient
{
    /// <summary>Windows gives the same answer when someone chooses No and when nobody answers for two minutes.</summary>
    public const string PermissionRefused = "Windows did not get administrator permission, so nothing that needs it was changed.";
    private const int PromptRefusedCode = 1223;
    private const int MaxPipeLineChars = 262_144;
    private static readonly TimeSpan LastWordsAfterStop = TimeSpan.FromSeconds(20);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly JsonSerializerOptions LineJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    [GeneratedRegex(@"^(?:LocalGuard\.Broker\.[0-9a-f]{32}|lgb\.[0-9a-f]{16})\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePipeNameRegex();

    // macOS uses the short form because Unix socket paths are limited to 104 characters
    internal static bool IsValidPipeName(string name) => SafePipeNameRegex().IsMatch(name);

    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;

    public BrokerClient(LocalGuardDb db, ILocalGuardLogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(db);
        _db = db;
        _logger = logger ?? NullLocalGuardLogger.Instance;
    }

    public async Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var brokerExe = LocateBrokerBinary();
        if (brokerExe is null)
        {
            return RecordFailure(request, "LocalGuard.Broker executable was not found alongside the application.");
        }

        string ipcDir;
        try
        {
            ipcDir = EnsurePrivateIpcDirectory();
        }
        catch (Exception ex)
        {
            return RecordFailure(request, $"Private IPC directory check failed: {ex.Message}");
        }

        var id = Guid.NewGuid().ToString("N");
        var reqPath = Path.Combine(ipcDir, $"localguard-req-{id}.json");
        var resPath = Path.Combine(ipcDir, $"localguard-res-{id}.json");

        try
        {
            await WriteRestrictedJsonAsync(reqPath, JsonSerializer.Serialize(request, JsonOptions), cancellationToken)
                .ConfigureAwait(false);

            var psi = BuildElevatedStartInfo(brokerExe, ["--request", reqPath, "--result", resPath]);

            _logger.Log(new LogEvent(LogLevel.Info, "admin.start", "Broker", $"Asked Windows for permission: {request.Action} {request.TargetId}"));
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return RecordFailure(request, "Elevation prompt was cancelled or process failed to start.");
            }

            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            BrokerResult result;
            if (File.Exists(resPath) && !HasReparsePointInPath(resPath))
            {
                var raw = await File.ReadAllTextAsync(resPath, cancellationToken).ConfigureAwait(false);
                result = JsonSerializer.Deserialize<BrokerResult>(raw, JsonOptions) ?? new BrokerResult
                {
                    Succeeded = proc.ExitCode == 0,
                    ExitCode = proc.ExitCode,
                    Summary = $"Broker exited with code {proc.ExitCode}."
                };
            }
            else
            {
                result = new BrokerResult
                {
                    Succeeded = proc.ExitCode == 0,
                    ExitCode = proc.ExitCode,
                    Summary = $"Broker exited with code {proc.ExitCode} without writing a valid result file."
                };
            }

            _db.AppendAudit(new AuditRecord
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                Source = "BrokerClient",
                Action = request.Action.ToString(),
                Target = SecretRedactor.Redact(request.TargetId ?? "LocalDevice"),
                Reason = request.Reason,
                PrivilegeLevel = "ElevatedOnDemand",
                Result = result.Succeeded ? "Succeeded" : $"Failed ({result.ExitCode})",
                VerificationStatus = result.Succeeded ? "PendingRescan" : "Failed",
                Details = DescribeForRecord(result.Summary, result.RedactedOutput)
            });

            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            RecordFailure(request, "Elevated operation cancelled by caller.");
            throw;
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == PromptRefusedCode)
        {
            // Quiet: recorded as an answer of the user, not as an error. Windows' own text is translated, so it cannot be recognized later.
            return RecordFailure(request, PermissionRefused);
        }
        catch (Exception ex)
        {
            return RecordFailure(request, ex.Message);
        }
        finally
        {
            SafeDeleteFile(reqPath);
            SafeDeleteFile(resPath);
        }
    }

    public async Task<BrokerBatchResult> ExecuteBatchAsync(
        BrokerBatchRequest request,
        Action<BrokerStreamEvent>? onStreamEvent,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        var brokerExe = LocateBrokerBinary();
        if (brokerExe is null)
        {
            return RecordBatchFailure(request, "LocalGuard.Broker executable was not found alongside the application.", onStreamEvent);
        }

        string ipcDir;
        try
        {
            ipcDir = EnsurePrivateIpcDirectory();
        }
        catch (Exception ex)
        {
            return RecordBatchFailure(request, $"Private IPC directory check failed: {ex.Message}", onStreamEvent);
        }

        // Never reuse or mutate caller's SessionToken in place
        var ephemeralToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var payloadToSend = new BrokerBatchRequest
        {
            SessionToken = ephemeralToken,
            Steps = request.Steps
        };

        var id = Guid.NewGuid().ToString("N");
        var pipeName = OperatingSystem.IsMacOS() ? $"lgb.{id[..16]}" : $"LocalGuard.Broker.{id}";
        var reqPath = Path.Combine(ipcDir, $"localguard-batch-{id}.json");
        var resPath = Path.Combine(ipcDir, $"localguard-batch-res-{id}.json");

        try
        {
            if (!IsValidPipeName(pipeName))
            {
                return RecordBatchFailure(request, "Generated pipe name failed validation.", onStreamEvent);
            }

            await WriteRestrictedJsonAsync(reqPath, JsonSerializer.Serialize(payloadToSend, JsonOptions), cancellationToken)
                .ConfigureAwait(false);

            using var pipeServer = CreateRestrictedPipeServer(pipeName);

            var psi = BuildElevatedStartInfo(
                brokerExe,
                ["--batch-request", reqPath, "--pipe", pipeName, "--result", resPath]);

            _logger.Log(new LogEvent(LogLevel.Info, "admin.start", "Broker", $"Asked Windows for permission: {string.Join(", ", request.Steps.Select(s => $"{s.Action} {s.TargetId}"))}"));
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return RecordBatchFailure(request, "Elevation prompt was cancelled or process failed to start.", onStreamEvent);
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectCts.CancelAfter(TimeSpan.FromSeconds(30));

            try
            {
                await pipeServer.WaitForConnectionAsync(connectCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                TryTerminateBroker(proc);
                return RecordBatchFailure(request, $"Elevated broker failed to connect to pipe: {ex.Message}", onStreamEvent);
            }

            if (!VerifyPipePeerMatchesProcess(pipeServer, proc))
            {
                TryTerminateBroker(proc);
                return RecordBatchFailure(request, "Pipe peer PID verification failed — unexpected client connected.", onStreamEvent);
            }

            // Send CANCEL signal asynchronously over pipe if caller cancels
            await using var cancelReg = cancellationToken.Register(() =>
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        if (pipeServer.IsConnected)
                        {
                            var bytes = Encoding.UTF8.GetBytes("CANCEL\n");
                            await pipeServer.WriteAsync(bytes).ConfigureAwait(false);
                            await pipeServer.FlushAsync().ConfigureAwait(false);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
                    {
                        _logger.Info("Broker", $"The stop request could not be sent, because the administrator helper is already gone: {ex.Message}");
                    }
                });
            });

            var authOk = await AuthenticateAndReadStreamAsync(pipeServer, ephemeralToken, onStreamEvent, cancellationToken)
                .ConfigureAwait(false);

            if (!authOk)
            {
                TryTerminateBroker(proc);
                cancellationToken.ThrowIfCancellationRequested();
                return RecordBatchFailure(request, "Broker session authentication failed (pipe token mismatch or handshake timeout).", onStreamEvent);
            }

            using var exitCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try
            {
                await proc.WaitForExitAsync(exitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Quiet: the result below says that it was stopped
                TryTerminateBroker(proc);
            }

            BrokerBatchResult result;
            if (File.Exists(resPath) && !HasReparsePointInPath(resPath))
            {
                var raw = await File.ReadAllTextAsync(resPath, CancellationToken.None).ConfigureAwait(false);
                result = JsonSerializer.Deserialize<BrokerBatchResult>(raw, JsonOptions)
                         ?? new BrokerBatchResult { Succeeded = proc.HasExited && proc.ExitCode == 0 };
            }
            else
            {
                var exitCode = proc.HasExited ? proc.ExitCode : -1;
                result = new BrokerBatchResult
                {
                    Succeeded = exitCode == 0,
                    Cancelled = cancellationToken.IsCancellationRequested,
                    FailedCount = exitCode == 0 ? 0 : request.Steps.Count,
                    FailureReason = exitCode == 0 ? null : $"The administrator helper ended without a result (code {exitCode})."
                };
            }

            foreach (var sr in result.StepResults)
            {
                _db.AppendAudit(new AuditRecord
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    Source = "BrokerBatch",
                    Action = sr.Action.ToString(),
                    Target = SecretRedactor.Redact(sr.TargetId ?? "LocalDevice"),
                    Reason = "Single-UAC chronological pipeline batch step",
                    PrivilegeLevel = "ElevatedSingleSession",
                    Result = sr.Succeeded ? "Succeeded" : $"Failed ({sr.ExitCode})",
                    VerificationStatus = sr.Succeeded ? "PendingVerification" : "Failed",
                    Details = DescribeForRecord(sr.Summary, sr.RedactedOutput)
                });
            }

            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            var stopped = RecordBatchFailure(request, "Stopped by the user. Steps that had already finished stay in place.", onStreamEvent);
            stopped.Cancelled = true;
            return stopped;
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == PromptRefusedCode)
        {
            // Quiet: recorded as an answer of the user, not as an error
            var refused = RecordBatchFailure(request, PermissionRefused, onStreamEvent);
            refused.Cancelled = true;
            return refused;
        }
        catch (Exception ex)
        {
            return RecordBatchFailure(request, ex.Message, onStreamEvent);
        }
        finally
        {
            SafeDeleteFile(reqPath);
            SafeDeleteFile(resPath);
        }
    }

    public static async Task<bool> AuthenticateAndReadStreamAsync(
        Stream pipeStream,
        string expectedToken,
        Action<BrokerStreamEvent>? onEvent,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pipeStream);

        if (string.IsNullOrWhiteSpace(expectedToken))
        {
            return false;
        }

        using var reader = new StreamReader(pipeStream, new UTF8Encoding(false), leaveOpen: true);

        using var authCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        authCts.CancelAfter(TimeSpan.FromSeconds(10));

        string? firstLine;
        try
        {
            firstLine = await ReadBoundedLineAsync(reader, MaxPipeLineChars, authCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Broker", "The administrator helper did not identify itself", ex);
            return false;
        }

        if (string.IsNullOrWhiteSpace(firstLine)) return false;

        BrokerStreamEvent? authEvt;
        try
        {
            authEvt = JsonSerializer.Deserialize<BrokerStreamEvent>(firstLine, LineJsonOptions);
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Broker", "The administrator helper identified itself in a wrong way", ex);
            return false;
        }

        if (authEvt is null || !authEvt.EventType.Equals("Auth", StringComparison.Ordinal))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedToken);
        var actualBytes = Encoding.UTF8.GetBytes(authEvt.Message ?? string.Empty);
        if (expectedBytes.Length != actualBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
        {
            return false;
        }

        // After a stop the helper still tells how the running step ended. If nobody listened, it would wait for ever and lose its result.
        using var lastWords = new CancellationTokenSource();
        await using var stopped = cancellationToken.Register(() => lastWords.CancelAfter(LastWordsAfterStop));
        while (true)
        {
            string? line;
            try
            {
                line = await ReadBoundedLineAsync(reader, MaxPipeLineChars, lastWords.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex)
            {
                RunContext.Log.Warn("Broker", "The administrator helper did not end in time after it was told to stop", ex);
                break;
            }

            if (line is null) break;
            if (string.IsNullOrWhiteSpace(line)) continue;

            BrokerStreamEvent? evt;
            try
            {
                evt = JsonSerializer.Deserialize<BrokerStreamEvent>(line, LineJsonOptions);
            }
            catch (JsonException ex)
            {
                RunContext.Log.Warn("Broker", "A message from the administrator helper could not be read", ex);
                continue;
            }

            if (evt is not null)
            {
                evt.Message = SecretRedactor.Redact(evt.Message);
                onEvent?.Invoke(evt);
            }
        }

        return true;
    }

    private static async Task<string?> ReadBoundedLineAsync(
        StreamReader reader,
        int maxChars,
        CancellationToken cancellationToken)
    {
        var sb = new StringBuilder();
        var buffer = new char[1];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var read = await reader.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return sb.Length == 0 ? null : sb.ToString();
            }

            var ch = buffer[0];
            if (ch == '\n')
            {
                if (sb.Length > 0 && sb[^1] == '\r')
                {
                    sb.Length--;
                }
                return sb.ToString();
            }

            if (sb.Length >= maxChars)
            {
                throw new InvalidDataException($"Pipe frame exceeded maximum limit of {maxChars} characters.");
            }

            sb.Append(ch);
        }
    }

    internal static NamedPipeServerStream CreateRestrictedPipeServer(string pipeName)
    {
        if (OperatingSystem.IsWindows())
        {
            var pipeSecurity = new PipeSecurity();
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser is not null)
            {
                pipeSecurity.AddAccessRule(new PipeAccessRule(currentUser, PipeAccessRights.FullControl, AccessControlType.Allow));
            }

            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));

            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));

            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                0,
                0,
                pipeSecurity);
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    internal static bool VerifyPipePeerMatchesProcess(NamedPipeServerStream pipeServer, Process proc)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            if (GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out var clientPid))
            {
                return clientPid == (uint)proc.Id;
            }
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Broker", "Could not find out who answered", ex);
            return false;
        }

        return false;
    }

    private static ProcessStartInfo BuildElevatedStartInfo(string brokerExe, IEnumerable<string> brokerArgs)
    {
        if (OperatingSystem.IsWindows())
        {
            var psi = new ProcessStartInfo
            {
                FileName = brokerExe,
                UseShellExecute = true,
                Verb = "runas",
                CreateNoWindow = false
            };
            foreach (var a in brokerArgs) psi.ArgumentList.Add(a);
            return psi;
        }

        if (OperatingSystem.IsLinux())
        {
            var pkexec = File.Exists("/usr/bin/pkexec") ? "/usr/bin/pkexec" : "pkexec";
            var psi = new ProcessStartInfo
            {
                FileName = pkexec,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add(brokerExe);
            foreach (var a in brokerArgs) psi.ArgumentList.Add(a);
            return psi;
        }

        if (OperatingSystem.IsMacOS())
        {
            var quotedCmd = string.Join(" ", new[] { brokerExe }.Concat(brokerArgs).Select(QuotePosixArg));
            var escapedForAppleScript = quotedCmd.Replace("\\", "\\\\").Replace("\"", "\\\"");
            var psi = new ProcessStartInfo
            {
                FileName = "/usr/bin/osascript",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-e");
            psi.ArgumentList.Add($"do shell script \"{escapedForAppleScript}\" with administrator privileges");
            return psi;
        }

        var fallback = new ProcessStartInfo
        {
            FileName = brokerExe,
            UseShellExecute = false
        };
        foreach (var a in brokerArgs) fallback.ArgumentList.Add(a);
        return fallback;
    }

    private static string QuotePosixArg(string arg) =>
        $"'{arg.Replace("'", "'\"'\"'", StringComparison.Ordinal)}'";

    private static string EnsurePrivateIpcDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        var appDir = Path.Combine(localAppData, "LocalGuard");
        var ipcDir = Path.Combine(appDir, "ipc");

        if (HasReparsePointInPath(appDir) || HasReparsePointInPath(ipcDir))
        {
            throw new UnauthorizedAccessException("IPC directory path contains a symbolic link or NTFS junction.");
        }

        if (!Directory.Exists(ipcDir))
        {
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(appDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                Directory.CreateDirectory(ipcDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            else
            {
                Directory.CreateDirectory(ipcDir);
            }
        }

        return Path.GetFullPath(ipcDir);
    }

    private static async Task WriteRestrictedJsonAsync(string path, string content, CancellationToken ct)
    {
        if (HasReparsePointInPath(path))
        {
            throw new UnauthorizedAccessException("Refusing to write IPC file across a reparse point.");
        }

        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        await using var sw = new StreamWriter(fs, new UTF8Encoding(false));
        await sw.WriteAsync(content.AsMemory(), ct).ConfigureAwait(false);
        await sw.FlushAsync(ct).ConfigureAwait(false);
    }

    private static bool HasReparsePointInPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;

        var current = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(current)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        while (!string.IsNullOrEmpty(current) && !string.Equals(current, root, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                RunContext.Log.Warn("Broker", "A folder could not be checked, so it is not trusted", ex);
                return true;
            }

            current = Path.GetDirectoryName(current);
        }

        return false;
    }

    private static void SafeDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path) && !HasReparsePointInPath(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The file belongs to the administrator when somebody else's account allowed the step
            RunContext.Log.Info("Broker", $"A finished request file was left behind: {ex.Message}");
        }
    }

    private static void TryTerminateBroker(Process proc)
    {
        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            // Windows does not let a normal program stop an administrator one. The helper ends itself when the connection closes.
            RunContext.Log.Info("Broker", $"The administrator helper was left to end by itself: {ex.Message}");
        }
    }

    private BrokerResult RecordFailure(BrokerRequest request, string message)
    {
        var redacted = SecretRedactor.Redact(message);
        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Source = "BrokerClient",
            Action = request.Action.ToString(),
            Target = SecretRedactor.Redact(request.TargetId ?? "LocalDevice"),
            Reason = request.Reason,
            PrivilegeLevel = "ElevatedOnDemand",
            Result = "Failed",
            VerificationStatus = "Failed",
            Details = redacted
        });

        return new BrokerResult
        {
            Succeeded = false,
            ExitCode = -1,
            Summary = redacted,
            RedactedOutput = redacted
        };
    }

    private BrokerBatchResult RecordBatchFailure(
        BrokerBatchRequest request,
        string message,
        Action<BrokerStreamEvent>? onStreamEvent)
    {
        var redacted = SecretRedactor.Redact(message);
        onStreamEvent?.Invoke(new BrokerStreamEvent
        {
            EventType = "Error",
            Message = redacted,
            Succeeded = false
        });

        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Source = "BrokerBatch",
            Action = "ExecuteBatch",
            Target = Words.Count(request.Steps.Count, "step"),
            Reason = "Single-UAC batch execution",
            PrivilegeLevel = "ElevatedSingleSession",
            Result = "Failed",
            VerificationStatus = "Failed",
            Details = redacted
        });

        return new BrokerBatchResult
        {
            Succeeded = false,
            FailedCount = request.Steps.Count,
            FailureReason = redacted
        };
    }

    internal static string? LocateBrokerBinary()
    {
        var baseDir = AppContext.BaseDirectory;
        var exeName = OperatingSystem.IsWindows() ? "LocalGuard.Broker.exe" : "LocalGuard.Broker";
        var direct = Path.Combine(baseDir, exeName);
        if (File.Exists(direct) && !HasReparsePointInPath(direct))
        {
            return direct;
        }

#if DEBUG
        foreach (var config in new[] { "Debug", "Release" })
        {
            var candidate = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "LocalGuard.Broker", "bin", config, "net10.0", exeName));
            if (File.Exists(candidate) && !HasReparsePointInPath(candidate))
            {
                return candidate;
            }
        }
#endif

        return null;
    }

    /// <summary>What it means in the first line, then what Windows printed. The output alone can be in any language.</summary>
    internal static string DescribeForRecord(string summary, string output) =>
        SecretRedactor.Redact(summary.Length == 0 || output.StartsWith(summary, StringComparison.Ordinal) ? output : $"{summary}\n{output}".TrimEnd());
}
