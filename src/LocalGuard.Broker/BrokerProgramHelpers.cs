using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace LocalGuard.Broker;

internal sealed record BrokerCliArgs(
    string? RequestPath,
    string? BatchRequestPath,
    string? PipeName,
    string? ResultPath,
    string? ParseError)
{
    public bool IsBatchMode => !string.IsNullOrWhiteSpace(BatchRequestPath);
}

internal static partial class BrokerProgramHelpers
{
    [GeneratedRegex(@"^(?:LocalGuard\.Broker\.[0-9a-f]{32}|lgb\.[0-9a-f]{16})\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePipeNameRegex();

    [GeneratedRegex(@"^localguard-(?:req|batch|res|batch-res)-[0-9a-f]{32}\.json\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeIpcFileNameRegex();

    public static BrokerCliArgs ParseCliArgs(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);

        string? requestPath = null;
        string? batchRequestPath = null;
        string? pipeName = null;
        string? resultPath = null;

        var i = 0;
        while (i < args.Length)
        {
            var flag = args[i];
            if (!flag.StartsWith("--", StringComparison.Ordinal))
            {
                return new BrokerCliArgs(null, null, null, null, $"Unexpected positional argument '{flag}'.");
            }

            if (i + 1 >= args.Length)
            {
                return new BrokerCliArgs(null, null, null, null, $"Missing value for option '{flag}'.");
            }

            var value = args[i + 1];
            i += 2;
            if (string.IsNullOrWhiteSpace(value) || value.StartsWith("--", StringComparison.Ordinal))
            {
                return new BrokerCliArgs(null, null, null, null, $"Invalid value '{value}' for option '{flag}'.");
            }

            switch (flag)
            {
                case "--request":
                    if (requestPath is not null) return new BrokerCliArgs(null, null, null, null, "Duplicate '--request' option.");
                    requestPath = value;
                    break;
                case "--batch-request":
                    if (batchRequestPath is not null) return new BrokerCliArgs(null, null, null, null, "Duplicate '--batch-request' option.");
                    batchRequestPath = value;
                    break;
                case "--pipe":
                    if (pipeName is not null) return new BrokerCliArgs(null, null, null, null, "Duplicate '--pipe' option.");
                    pipeName = value;
                    break;
                case "--result":
                    if (resultPath is not null) return new BrokerCliArgs(null, null, null, null, "Duplicate '--result' option.");
                    resultPath = value;
                    break;
                default:
                    return new BrokerCliArgs(null, null, null, null, $"Unknown option '{flag}'.");
            }
        }

        if (requestPath is not null && batchRequestPath is not null)
        {
            return new BrokerCliArgs(null, null, null, null, "Cannot specify both '--request' and '--batch-request'.");
        }

        return new BrokerCliArgs(requestPath, batchRequestPath, pipeName, resultPath, null);
    }

    public static bool IsValidPipeName(string? pipeName) =>
        !string.IsNullOrWhiteSpace(pipeName) && SafePipeNameRegex().IsMatch(pipeName);

    public static (bool IsValid, string? CanonicalPath, string? Error) ValidateIpcFilePath(
        string? rawPath,
        string expectedFilePrefix,
        bool mustExist)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return (false, null, "IPC file path is empty.");
        }

        if (rawPath.Contains("..", StringComparison.Ordinal))
        {
            return (false, null, "IPC file path must not contain '..'.");
        }

        if (!Path.IsPathFullyQualified(rawPath))
        {
            return (false, null, "IPC file path must be fully qualified.");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(rawPath);
        }
        catch (Exception ex)
        {
            return (false, null, $"IPC file path is malformed: {ex.Message}"); // Quiet: the caller refuses the request with this reason
        }

        var fileName = Path.GetFileName(fullPath);
        if (!SafeIpcFileNameRegex().IsMatch(fileName) ||
            !fileName.StartsWith(expectedFilePrefix, StringComparison.Ordinal))
        {
            return (false, null, $"IPC filename '{fileName}' does not match strict '{expectedFilePrefix}<32hex>.json' pattern.");
        }

        var ipcDir = Path.GetDirectoryName(fullPath);
        var appDir = ipcDir is not null ? Path.GetDirectoryName(ipcDir) : null;
        if (ipcDir is null ||
            appDir is null ||
            !string.Equals(Path.GetFileName(ipcDir), "ipc", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(appDir), "LocalGuard", StringComparison.OrdinalIgnoreCase))
        {
            return (false, null, "IPC file must reside inside a LocalGuard\\ipc directory.");
        }

        // Reject world-shared system/temp roots even if LocalGuard\ipc existed there
        var parentRoot = Path.GetDirectoryName(appDir);
        if (string.IsNullOrWhiteSpace(parentRoot))
        {
            return (false, null, "IPC parent root is invalid.");
        }

        var normalizedFull = fullPath.Replace('\\', '/');
#pragma warning disable S5443 // Explicit blocklist rejecting world-writable temp directories, not using them
        if (normalizedFull.StartsWith("/tmp/", StringComparison.OrdinalIgnoreCase) ||
            normalizedFull.Contains("/Windows/Temp/", StringComparison.OrdinalIgnoreCase) ||
            normalizedFull.Contains("/Windows/System32/", StringComparison.OrdinalIgnoreCase))
        {
            return (false, null, "IPC files are forbidden inside shared temp or Windows system directories.");
        }
#pragma warning restore S5443

        // Check every ancestor up to root for symlinks / NTFS junctions (CWE-59)
        if (HasReparsePointInPath(ipcDir) || HasReparsePointInPath(fullPath))
        {
            return (false, null, "IPC path contains a symbolic link or NTFS junction (ReparsePoint rejected).");
        }

        if (mustExist && !File.Exists(fullPath))
        {
            return (false, null, $"IPC request file does not exist: {fullPath}");
        }

        return (true, fullPath, null);
    }

    public static bool HasReparsePointInPath(string path)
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
                    var attrs = File.GetAttributes(current);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
            }
            catch (Exception)
            {
                return true; // Quiet: a path that cannot be inspected is refused, and the refusal is reported
            }

            current = Path.GetDirectoryName(current);
        }

        return false;
    }

    public static void SafeWriteResultJson(string canonicalResultPath, string jsonContent)
    {
        var dir = Path.GetDirectoryName(canonicalResultPath);
        if (string.IsNullOrWhiteSpace(dir) || HasReparsePointInPath(dir))
        {
            throw new UnauthorizedAccessException("Refusing to write result outside a verified non-reparse directory.");
        }

        if (File.Exists(canonicalResultPath))
        {
            if ((File.GetAttributes(canonicalResultPath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException("Refusing to overwrite a symlink/reparse target result file.");
            }
        }

        var tmpPath = Path.Combine(dir, $".tmp-{Guid.NewGuid():N}.json");
        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var sw = new StreamWriter(fs, new System.Text.UTF8Encoding(false)))
            {
                sw.Write(jsonContent);
                sw.Flush();
            }

            if (File.Exists(canonicalResultPath) &&
                (File.GetAttributes(canonicalResultPath) & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException("Result target became a reparse point before atomic move.");
            }

            File.Move(tmpPath, canonicalResultPath, overwrite: true);
        }
        finally
        {
            File.Delete(tmpPath); // gone already when the move worked
        }
    }

    public static void SafeDeleteRequestFile(string canonicalRequestPath)
    {
        if (!File.Exists(canonicalRequestPath)) return;
        if (HasReparsePointInPath(canonicalRequestPath)) return;
        File.Delete(canonicalRequestPath);
    }

    [DllImport("libc", EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint GetEffectiveUid();

    public static bool IsProcessElevated()
    {
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        try
        {
            return GetEffectiveUid() == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Quiet: another way of finding out follows
            return string.Equals(Environment.UserName, "root", StringComparison.Ordinal);
        }
    }
}
