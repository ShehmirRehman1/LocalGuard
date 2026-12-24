using LocalGuard.Core.Guide;
using System.Globalization;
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
public sealed class PathRepairService
{
    private const string BackupPathKey = "path.backup.user.latest";
    private const string BackupKindKey = "path.backup.user.kind";
    private const string BackupTimestampKey = "path.backup.user.timestamp_utc";

    private readonly LocalGuardDb _db;
    private readonly IUserPathStore _store;
    private readonly ILocalGuardLogger _logger;

    /// <param name="store">Always given by the caller, so that a test can never change the real search path of the PC it runs on.</param>
    public PathRepairService(LocalGuardDb db, IUserPathStore store, ILocalGuardLogger? logger = null) =>
        (_db, _store, _logger) = (db, store, logger ?? NullLocalGuardLogger.Instance);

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

        // A quoted folder may contain the separator. Taking such a path apart would break it.
        if (rawPath.Split('"').Where((_, i) => i % 2 == 1).Any(quoted => quoted.Contains(OperatingSystem.IsWindows() ? ';' : ':'))) return (rawPath, 0, 0, []);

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

            // Variables are filled in only to compare and to look, while the entry stays as the person wrote it (e.g. %USERPROFILE%\bin)
            var expanded = Environment.ExpandEnvironmentVariables(normalized);
            if (!seen.Add(expanded.TrimEnd('\\', '/')))
            {
                dupes++;
                removed.Add($"[Duplicate] {normalized}");
                continue;
            }

            // A folder on another computer may be out of reach now, and a variable may be newer than this program
            if (OperatingSystem.IsWindows() && (expanded.StartsWith(@"\\", StringComparison.Ordinal) || expanded.Contains('%')))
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
                RemovedEntries: ["The search path can only be cleaned on Windows."]);
        }

        var (original, _) = _store.Read();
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
            return (false, "The search path can only be cleaned on Windows.");
        }

        var (original, originalKind) = _store.Read();
        var (proposed, dupes, missing, _) = BuildCleanedPath(original, Directory.Exists, ignoreCase: true);
        if (dupes == 0 && missing == 0)
        {
            return (true, "Your search path has no double or missing folders.");
        }

        try
        {
            var now = DateTimeOffset.UtcNow;
            var kindText = originalKind == RegistryValueKind.ExpandString ? "ExpandString" : "String";

            _db.SetSetting(BackupPathKey, original);
            _db.SetSetting(BackupKindKey, kindText);
            _db.SetSetting(BackupTimestampKey, now.ToString("O", CultureInfo.InvariantCulture));

            var targetKind = (originalKind == RegistryValueKind.ExpandString || proposed.Contains('%'))
                ? RegistryValueKind.ExpandString
                : RegistryValueKind.String;
            WriteAndCheck(proposed, targetKind);

            var summary = $"PATH was cleaned: {Words.Count(dupes, "double entry", "double entries")} and {Words.Count(missing, "missing folder")} removed. The old list is kept.";
            _logger.Info("PathRepair", summary);
            _db.AppendAudit(new AuditRecord
            {
                Source = "PathRepair",
                Action = "CleanUserPath",
                Target = "HKCU\\Environment\\Path",
                Reason = "The person chose to remove double and missing folders from the search path",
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
            return (false, $"The search path could not be changed: {ex.Message}");
        }
    }

    public (bool Succeeded, string Summary) RestorePreviousUserPath()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "The search path can only be put back on Windows.");
        }

        var backup = _db.GetSetting(BackupPathKey);
        if (backup is null)
        {
            return (false, "There is no old search path to put back.");
        }

        try
        {
            var savedKind = _db.GetSetting(BackupKindKey);
            var targetKind = (string.Equals(savedKind, "ExpandString", StringComparison.OrdinalIgnoreCase) || backup.Contains('%'))
                ? RegistryValueKind.ExpandString
                : RegistryValueKind.String;
            // Programs installed since then have added their own folders, which must stay
            var known = backup.Split(';', StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var newer = _store.Read().Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(e => !known.Contains(e)).ToList();
            if (newer.Count > 0) backup = $"{backup.TrimEnd(';')};{string.Join(';', newer)}";
            WriteAndCheck(backup, newer.Exists(e => e.Contains('%')) ? RegistryValueKind.ExpandString : targetKind);
            var savedAt = DateTimeOffset.TryParse(_db.GetSetting(BackupTimestampKey), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time) ? $" saved on {time.ToLocalTime().ToString("MMM d, yyyy, h:mm tt", CultureInfo.CurrentCulture)}" : string.Empty;
            var summary = $"The old PATH is back{savedAt}.{(newer.Count > 0 ? $" {Words.Count(newer.Count, "folder")} added since then stayed." : string.Empty)}";
            _logger.Info("PathRepair", summary);
            _db.AppendAudit(new AuditRecord
            {
                Source = "PathRepair",
                Action = "RestoreUserPath",
                Target = "HKCU\\Environment\\Path",
                Reason = "The person chose to put the old search path back",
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
            return (false, $"The old search path could not be put back: {ex.Message}");
        }
    }

    [SupportedOSPlatform("windows")]
    private void WriteAndCheck(string value, RegistryValueKind kind)
    {
        _store.Write(value, kind);
        if (_store.Read().Value != value) throw new IOException("Windows did not keep the new search path.");
    }
}
