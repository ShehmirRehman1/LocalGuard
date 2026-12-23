using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using Microsoft.Win32;

namespace LocalGuard.Platform.Universal;

public sealed record PathCleanupPreview(
    bool Supported,
    string OriginalPath,
    string ProposedPath,
    int DuplicatesRemoved,
    int MissingRemoved,
    List<string> RemovedEntries);

/// <summary>
/// Provides preview, backup-first user-scope PATH deduplication/pruning, and instant rollback
/// without touching system-wide machine PATH or arbitrary registry locations.
/// </summary>
public sealed class PathRepairService(LocalGuardDb db, ILocalGuardLogger? logger = null)
{
    private const string BackupPathKey = "path.backup.user.latest";
    private const string BackupKindKey = "path.backup.user.kind";
    private const string BackupTimestampKey = "path.backup.user.timestamp_utc";
    private const string InitialBackupKey = "path.backup.user.initial";

    private readonly LocalGuardDb _db = db;
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public bool HasBackup() => !string.IsNullOrWhiteSpace(_db.GetSetting(BackupPathKey));

    public static (string CleanedPath, int DuplicatesRemoved, int MissingRemoved, List<string> RemovedEntries) BuildCleanedPath(
        string? rawPath,
        Func<string, bool> directoryExists,
        bool ignoreCase,
        Func<string, bool>? rootMounted = null)
    {
        ArgumentNullException.ThrowIfNull(directoryExists);

        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return (string.Empty, 0, 0, []);
        }

        var sep = OperatingSystem.IsWindows() ? ';' : ':';
        var comparer = ignoreCase ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var seen = new HashSet<string>(comparer);
        var kept = new List<string>();
        var removed = new List<string>();
        var dupes = 0;
        var missing = 0;

        foreach (var rawEntry in rawPath.Split(sep, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var normalized = rawEntry.Trim('"');
            if (string.IsNullOrWhiteSpace(normalized)) continue;

            if (!seen.Add(normalized))
            {
                dupes++;
                removed.Add($"[Duplicate] {normalized}");
                continue;
            }

            // Expand variables only to check existence, while preserving the user's literal entry (e.g. %USERPROFILE%\bin)
            var expanded = Environment.ExpandEnvironmentVariables(normalized);
            if (OperatingSystem.IsWindows() && expanded.StartsWith(@"\\", StringComparison.Ordinal))
            {
                kept.Add(normalized);
                continue;
            }

            var root = Path.GetPathRoot(expanded);
            if (!string.IsNullOrWhiteSpace(root) && root.Length >= 2 && root[1] == ':')
            {
                var isMounted = rootMounted is not null
                    ? rootMounted(root)
                    : !OperatingSystem.IsWindows() ||
                      root.Equals(Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase) ||
                      Directory.Exists(root);
                if (!isMounted)
                {
                    // Keep entries on currently unmounted/removable drives rather than deleting them
                    kept.Add(normalized);
                    continue;
                }
            }

            if (!directoryExists(expanded))
            {
                missing++;
                removed.Add($"[Missing] {normalized}");
                continue;
            }

            kept.Add(normalized);
        }

        return (string.Join(sep, kept), dupes, missing, removed);
    }

    public PathCleanupPreview PreviewUserPathCleanup()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new PathCleanupPreview(
                Supported: false,
                OriginalPath: string.Empty,
                ProposedPath: string.Empty,
                DuplicatesRemoved: 0,
                MissingRemoved: 0,
                RemovedEntries: ["Automatic PATH editing is currently supported for User PATH on Windows."]);
        }

        var (original, _) = ReadRawUserPath();
        var (cleaned, dupes, missing, removed) = BuildCleanedPath(original, Directory.Exists, ignoreCase: true);
        return new PathCleanupPreview(
            Supported: true,
            OriginalPath: original,
            ProposedPath: cleaned,
            DuplicatesRemoved: dupes,
            MissingRemoved: missing,
            RemovedEntries: removed);
    }

    public (bool Succeeded, string Summary) ApplyUserPathCleanup()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Automatic User PATH cleanup is only supported on Windows.");
        }

        var (original, originalKind) = ReadRawUserPath();
        var (proposed, dupes, missing, _) = BuildCleanedPath(original, Directory.Exists, ignoreCase: true);
        if (dupes == 0 && missing == 0)
        {
            return (true, "Your User PATH already has zero duplicates or missing directories.");
        }

        try
        {
            var now = DateTimeOffset.UtcNow;
            var kindText = originalKind == RegistryValueKind.ExpandString ? "ExpandString" : "String";

            if (_db.GetSetting(InitialBackupKey) is null)
            {
                _db.SetSetting(InitialBackupKey, original);
            }
            _db.SetSetting($"path.backup.user.history.{now.ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture)}", original);
            _db.SetSetting(BackupPathKey, original);
            _db.SetSetting(BackupKindKey, kindText);
            _db.SetSetting(BackupTimestampKey, now.ToString("O", CultureInfo.InvariantCulture));

            var targetKind = (originalKind == RegistryValueKind.ExpandString || proposed.Contains('%'))
                ? RegistryValueKind.ExpandString
                : RegistryValueKind.String;
            WriteUserPath(proposed, targetKind);

            var summary = $"Cleaned User PATH: removed {dupes} duplicate(s) and {missing} missing folder(s) (backup saved for rollback).";
            _logger.Info("PathRepair", summary);
            _db.AppendAudit(new AuditRecord
            {
                Source = "PathRepair",
                Action = "CleanUserPath",
                Target = "HKCU\\Environment\\Path",
                Reason = "User requested deduplication and pruning of stale User PATH entries",
                PrivilegeLevel = "StandardUser",
                Result = "Succeeded",
                VerificationStatus = "Verified",
                Details = summary
            });
            return (true, summary);
        }
        catch (Exception ex)
        {
            _logger.Error("PathRepair", "Failed updating User PATH", ex);
            return (false, $"Failed to update User PATH: {ex.Message}");
        }
    }

    public (bool Succeeded, string Summary) RestorePreviousUserPath()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "User PATH restore is only supported on Windows.");
        }

        var backup = _db.GetSetting(BackupPathKey);
        if (backup is null)
        {
            return (false, "No saved User PATH backup exists in LocalGuard database.");
        }

        try
        {
            var savedKind = _db.GetSetting(BackupKindKey);
            var targetKind = (string.Equals(savedKind, "ExpandString", StringComparison.OrdinalIgnoreCase) || backup.Contains('%'))
                ? RegistryValueKind.ExpandString
                : RegistryValueKind.String;
            WriteUserPath(backup, targetKind);
            var backupTs = _db.GetSetting(BackupTimestampKey) ?? "unknown time";
            var summary = $"Restored previous User PATH from backup captured at {backupTs}.";
            _logger.Info("PathRepair", summary);
            _db.AppendAudit(new AuditRecord
            {
                Source = "PathRepair",
                Action = "RestoreUserPath",
                Target = "HKCU\\Environment\\Path",
                Reason = "User requested rollback to pre-cleanup User PATH",
                PrivilegeLevel = "StandardUser",
                Result = "Succeeded",
                VerificationStatus = "Verified",
                Details = summary
            });
            return (true, summary);
        }
        catch (Exception ex)
        {
            _logger.Error("PathRepair", "Failed restoring previous User PATH", ex);
            return (false, $"Failed to restore User PATH: {ex.Message}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static (string Value, RegistryValueKind Kind) ReadRawUserPath()
    {
        using var envKey = Registry.CurrentUser.OpenSubKey("Environment", writable: false);
        if (envKey is null) return (string.Empty, RegistryValueKind.String);

        var rawVal = envKey.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? string.Empty;
        RegistryValueKind kind;
        try
        {
            kind = envKey.GetValueKind("Path");
        }
        catch (IOException)
        {
            // Quiet: there is no user path yet, so there is no kind either
            kind = rawVal.Contains('%') ? RegistryValueKind.ExpandString : RegistryValueKind.String;
        }
        return (rawVal, kind);
    }

    [SupportedOSPlatform("windows")]
    private static void WriteUserPath(string value, RegistryValueKind kind)
    {
        using var envKey = Registry.CurrentUser.OpenSubKey("Environment", writable: true)
            ?? throw new InvalidOperationException("Cannot open HKCU\\Environment for writing.");
        envKey.SetValue("Path", value, kind);
        _ = SendMessageTimeoutW((IntPtr)0xffff, 0x001A, IntPtr.Zero, "Environment", 0x0002, 1000, out _);
    }

    [SupportedOSPlatform("windows")]
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr SendMessageTimeoutW(
        IntPtr hWnd,
        uint msg,
        IntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out IntPtr lpdwResult);
}
