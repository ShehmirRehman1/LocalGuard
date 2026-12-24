using System.Globalization;
using System.Text.Json;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

public sealed partial class LocalGuardDb
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly Lock _initLock = new();
    private volatile bool _initialized;

    public string DbPath { get; }
    public string? LastRecoveryWarning { get; private set; }

    public LocalGuardDb(string? dbPath = null)
    {
        DbPath = dbPath ?? GetDefaultDbPath();
        var dir = Path.GetDirectoryName(DbPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }
    }

    public static string GetDefaultDataDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        }
        return Path.Combine(baseDir, "LocalGuard");
    }

    /// <summary>Where this database is. Reports, removed files and downloads belong beside it.</summary>
    public string Folder => Path.GetDirectoryName(Path.GetFullPath(DbPath))!;

    public static string GetDefaultDbPath() => Path.Combine(GetDefaultDataDirectory(), "localguard.db");

    public void Initialize()
    {
        if (_initialized) return;

        string? recoveryWarning = null;
        lock (_initLock)
        {
            if (_initialized) return;

            try
            {
                if (!InitializeCore()) recoveryWarning = Recreate("The local database had an older layout, so it was deleted and a new one was started.");
            }
            catch (Exception ex) when (IsCorruptDatabaseException(ex))
            {
                // Quiet: the warning goes to the log as soon as the new database is ready
                recoveryWarning = Recreate("The local database was damaged, so it was deleted and a new one was started.");
            }

            LastRecoveryWarning = recoveryWarning;

            _initialized = true;
        }

        if (!string.IsNullOrWhiteSpace(recoveryWarning))
        {
            AppendAudit(new AuditRecord
            {
                Source = "Storage",
                Action = "RecoverCorruptDatabase",
                Target = DbPath,
                Reason = "Automatic startup integrity recovery",
                Result = "Recovered",
                VerificationStatus = "Verified",
                Details = recoveryWarning
            });
        }
    }

    private bool InitializeCore()
    {
        using var conn = OpenConnection();
        using (var check = conn.CreateCommand())
        {
            check.CommandText = "PRAGMA quick_check;";
            var status = check.ExecuteScalar()?.ToString();
            if (!string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"SQLite integrity quick_check returned '{status}'.");
            }
        }

        using (var wal = conn.CreateCommand())
        {
            wal.CommandText = "PRAGMA journal_mode = WAL;";
            wal.ExecuteNonQuery();
        }
        return DatabaseSchema.TryPrepare(conn);
    }

    private static bool IsCorruptDatabaseException(Exception ex) =>
        ex is SqliteException { SqliteErrorCode: 11 or 26 } or InvalidDataException;

    private string Recreate(string reason)
    {
        SqliteConnection.ClearAllPools();
        File.Delete(DbPath);
        TryDeleteSidecar($"{DbPath}-wal");
        TryDeleteSidecar($"{DbPath}-shm");
        InitializeCore();
        return reason;
    }

    private static void TryDeleteSidecar(string sidecarPath)
    {
        try
        {
            if (File.Exists(sidecarPath)) File.Delete(sidecarPath);
        }
        catch (IOException)
        {
            // Quiet: a leftover side file is ignored once the main file is gone
        }
    }

    public void SaveSnapshot(DeviceScanSnapshot snapshot, int maxRetained = 30)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Initialize();
        var json = PrivacyScrubber.RedactJson(JsonSerializer.Serialize(snapshot, JsonOptions));

        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var insert = conn.CreateCommand())
        {
            insert.Transaction = tx;
            insert.CommandText = """
                INSERT OR REPLACE INTO scan_snapshots
                    (id, timestamp_utc, overall_status, app_count, finding_count, points, duration_ms, payload_json)
                VALUES
                    ($id, $ts, $status, $apps, $findings, $points, $duration, $json);
                """;
            insert.Parameters.AddWithValue("$id", snapshot.Id);
            insert.Parameters.AddWithValue("$ts", snapshot.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
            insert.Parameters.AddWithValue("$status", (int)snapshot.OverallStatus);
            insert.Parameters.AddWithValue("$apps", snapshot.SoftwareInventory.Apps().Count);
            insert.Parameters.AddWithValue("$findings", snapshot.Findings.Count);
            insert.Parameters.AddWithValue("$points", DeviceReportBuilder.ComputeHealthScore(snapshot));
            insert.Parameters.AddWithValue("$duration", snapshot.DurationMs);
            insert.Parameters.AddWithValue("$json", json);
            insert.ExecuteNonQuery();
        }

        if (maxRetained > 0)
        {
            using var prune = conn.CreateCommand();
            prune.Transaction = tx;
            prune.CommandText = """
                DELETE FROM scan_snapshots
                WHERE id NOT IN (
                    SELECT id FROM scan_snapshots
                    ORDER BY timestamp_utc DESC
                    LIMIT $keep
                );
                """;
            prune.Parameters.AddWithValue("$keep", maxRetained);
            prune.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public DeviceScanSnapshot? GetLatestSnapshot() => GetRecentSnapshots(1).FirstOrDefault();

    /// <summary>All saved scans, newest first, without reading what is in them.</summary>
    public List<SavedScan> GetSavedScans()
    {
        Initialize();
        var scans = new List<SavedScan>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, timestamp_utc, points, finding_count, app_count FROM scan_snapshots ORDER BY timestamp_utc DESC;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            scans.Add(new SavedScan(reader.GetString(0), DateTimeOffset.Parse(reader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind), reader.GetInt32(2), reader.GetInt32(3), reader.GetInt32(4)));
        }

        return scans;
    }

    /// <summary>One saved scan, or null when it is no longer there or damaged.</summary>
    public DeviceScanSnapshot? GetSnapshot(string id) => ReadSnapshots(1, id).FirstOrDefault();

    public List<DeviceScanSnapshot> GetRecentSnapshots(int limit = 20) => ReadSnapshots(limit, null);

    private List<DeviceScanSnapshot> ReadSnapshots(int limit, string? id)
    {
        Initialize();
        var results = new List<DeviceScanSnapshot>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT payload_json
            FROM scan_snapshots
            WHERE $id IS NULL OR id = $id
            ORDER BY timestamp_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$id", (object?)id ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$limit", Math.Max(0, limit));

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var json = reader.GetString(0);
            try
            {
                var snapshot = JsonSerializer.Deserialize<DeviceScanSnapshot>(json, JsonOptions);
                if (snapshot is not null)
                {
                    results.Add(snapshot);
                }
            }
            catch (JsonException ex)
            {
                RunContext.Log.Warn("Database", "A saved scan is damaged and was left out of the history", ex);
            }
        }
        return results;
    }

    public void AppendAudit(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_events
                (timestamp_utc, source, action, target, reason, privilege_level, result, verification_status, details)
            VALUES
                ($ts, $source, $action, $target, $reason, $priv, $result, $verify, $details);
            """;
        cmd.Parameters.AddWithValue("$ts", record.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$source", SecretRedactor.Redact(record.Source));
        cmd.Parameters.AddWithValue("$action", SecretRedactor.Redact(record.Action));
        cmd.Parameters.AddWithValue("$target", SecretRedactor.Redact(record.Target));
        cmd.Parameters.AddWithValue("$reason", SecretRedactor.Redact(record.Reason));
        cmd.Parameters.AddWithValue("$priv", record.PrivilegeLevel);
        cmd.Parameters.AddWithValue("$result", SecretRedactor.Redact(record.Result));
        cmd.Parameters.AddWithValue("$verify", record.VerificationStatus);
        cmd.Parameters.AddWithValue("$details", SecretRedactor.Redact(record.Details));
        cmd.ExecuteNonQuery();
        // The history keeps a limited number of entries, the log keeps all of them for 90 days
        RunContext.Log.Log(new LogEvent(LogLevel.Info, "change", record.Source, $"{record.Action} {record.Target}: {record.Result}. {record.Reason}") { Outcome = record.VerificationStatus });
    }

    public List<AuditRecord> GetRecentAuditEvents(int limit = 100) => ReadAudit(Math.Max(0, limit), null);

    /// <summary>The newest record of every kind of action, however long ago it was.</summary>
    /// <param name="without">Records with exactly these details do not count, such as those of a refused permission.</param>
    public List<AuditRecord> GetLastOfEachAction(string without) => ReadAudit(-1, without);

    private List<AuditRecord> ReadAudit(int limit, string? newestWithout)
    {
        Initialize();
        var list = new List<AuditRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, timestamp_utc, source, action, target, reason, privilege_level, result, verification_status, details
            FROM audit_events
            WHERE $without IS NULL OR id IN (SELECT MAX(id) FROM audit_events WHERE details <> $without GROUP BY action)
            ORDER BY id DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);
        cmd.Parameters.AddWithValue("$without", (object?)newestWithout ?? DBNull.Value);

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new AuditRecord
            {
                Id = reader.GetInt64(0),
                TimestampUtc = ParseTimestampSafe(reader.GetString(1)),
                Source = reader.GetString(2),
                Action = reader.GetString(3),
                Target = reader.GetString(4),
                Reason = reader.GetString(5),
                PrivilegeLevel = reader.GetString(6),
                Result = reader.GetString(7),
                VerificationStatus = reader.GetString(8),
                Details = reader.GetString(9)
            });
        }
        return list;
    }

    public string? GetSetting(string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM app_settings WHERE key = $key;";
        cmd.Parameters.AddWithValue("$key", key);
        return cmd.ExecuteScalar() as string;
    }

    public void SetSetting(string key, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO app_settings (key, value, updated_utc)
            VALUES ($key, $value, $ts);
            """;
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$value", value);
        cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        cmd.ExecuteNonQuery();
    }

    public void DeleteSetting(string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM app_settings WHERE key = $key;";
        cmd.Parameters.AddWithValue("$key", key);
        cmd.ExecuteNonQuery();
    }

    public List<string> GetExcludedPackageIds()
    {
        var raw = GetSetting("updates.excluded_ids");
        if (string.IsNullOrWhiteSpace(raw)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<string>>(raw, JsonOptions) ?? [];
        }
        catch (JsonException ex)
        {
            RunContext.Log.Error("Database", "The list of updates to leave alone is damaged, so nothing is left out", ex);
            return [];
        }
    }

    public void SetExcludedPackageIds(IEnumerable<string> ids)
    {
        ArgumentNullException.ThrowIfNull(ids);
        var clean = ids
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();
        SetSetting("updates.excluded_ids", JsonSerializer.Serialize(clean, JsonOptions));
    }

    public UpdateChoices GetUpdateChoices() => new(
        GetSetting("updates.scope") == nameof(UpdateScope.SecurityOnly) ? UpdateScope.SecurityOnly : UpdateScope.Everything,
        GetSetting("updates.include_previews") == "true");

    public void SetUpdateChoices(UpdateChoices choices)
    {
        ArgumentNullException.ThrowIfNull(choices);
        SetSetting("updates.scope", choices.Scope.ToString());
        SetSetting("updates.include_previews", choices.IncludePreviews ? "true" : "false");
    }

    public List<PinnedPackageRecord> GetPinnedPackages()
    {
        Initialize();

        var list = new List<PinnedPackageRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT source, package_id, pinned_version, pinned_utc, reason
            FROM pinned_packages
            ORDER BY source, package_id;
            """;
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new PinnedPackageRecord
            {
                Source = reader.GetString(0),
                PackageId = reader.GetString(1),
                PinnedVersion = reader.GetString(2),
                PinnedUtc = ParseTimestampSafe(reader.GetString(3)),
                Reason = reader.GetString(4)
            });
        }
        return list;
    }

    public void PinPackage(PinnedPackageRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var del = conn.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM pinned_packages WHERE lower(source) = lower($src) AND lower(package_id) = lower($pid);";
            del.Parameters.AddWithValue("$src", record.Source);
            del.Parameters.AddWithValue("$pid", record.PackageId);
            del.ExecuteNonQuery();
        }

        using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR REPLACE INTO pinned_packages (source, package_id, pinned_version, pinned_utc, reason)
                VALUES ($src, $pid, $ver, $ts, $reason);
                """;
            cmd.Parameters.AddWithValue("$src", SecretRedactor.Redact(record.Source));
            cmd.Parameters.AddWithValue("$pid", SecretRedactor.Redact(record.PackageId));
            cmd.Parameters.AddWithValue("$ver", SecretRedactor.Redact(record.PinnedVersion));
            cmd.Parameters.AddWithValue("$ts", record.PinnedUtc.ToString("O", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$reason", SecretRedactor.Redact(record.Reason));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public void UnpinPackage(string source, string packageId)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(packageId);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM pinned_packages WHERE lower(source) = lower($src) AND lower(package_id) = lower($pid);";
        cmd.Parameters.AddWithValue("$src", source);
        cmd.Parameters.AddWithValue("$pid", packageId);
        cmd.ExecuteNonQuery();
    }

    public List<SkippedVersionRecord> GetSkippedVersions()
    {
        Initialize();
        var list = new List<SkippedVersionRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT source, package_id, skipped_version, skipped_utc FROM skipped_versions ORDER BY source, package_id;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new SkippedVersionRecord
            {
                Source = reader.GetString(0),
                PackageId = reader.GetString(1),
                SkippedVersion = reader.GetString(2),
                SkippedUtc = ParseTimestampSafe(reader.GetString(3))
            });
        }
        return list;
    }

    public void SkipPackageVersion(SkippedVersionRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var del = conn.CreateCommand())
        {
            del.Transaction = tx;
            del.CommandText = "DELETE FROM skipped_versions WHERE lower(source) = lower($src) AND lower(package_id) = lower($pid);";
            del.Parameters.AddWithValue("$src", record.Source);
            del.Parameters.AddWithValue("$pid", record.PackageId);
            del.ExecuteNonQuery();
        }

        using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR REPLACE INTO skipped_versions (source, package_id, skipped_version, skipped_utc)
                VALUES ($src, $pid, $ver, $ts);
                """;
            cmd.Parameters.AddWithValue("$src", SecretRedactor.Redact(record.Source));
            cmd.Parameters.AddWithValue("$pid", SecretRedactor.Redact(record.PackageId));
            cmd.Parameters.AddWithValue("$ver", SecretRedactor.Redact(record.SkippedVersion));
            cmd.Parameters.AddWithValue("$ts", record.SkippedUtc.ToString("O", CultureInfo.InvariantCulture));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public void ClearSkippedVersion(string source, string packageId)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(packageId);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM skipped_versions WHERE lower(source) = lower($src) AND lower(package_id) = lower($pid);";
        cmd.Parameters.AddWithValue("$src", source);
        cmd.Parameters.AddWithValue("$pid", packageId);
        cmd.ExecuteNonQuery();
    }

    public void SavePrivilegedHardwareProbe(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return;
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO privileged_hardware_cache (id, captured_utc, payload_json)
            VALUES (1, $ts, $json);
            """;
        cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$json", PrivacyScrubber.RedactJson(json));
        cmd.ExecuteNonQuery();
    }

    public string? GetPrivilegedHardwareProbe()
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM privileged_hardware_cache WHERE id = 1;";
        return cmd.ExecuteScalar() as string;
    }

    public void SaveManifestBaseline(string id, string name, string platform, string manifestJson)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO manifest_baselines (id, name, created_utc, platform, manifest_json)
            VALUES ($id, $name, $ts, $platform, $json);
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$name", SecretRedactor.Redact(name));
        cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$platform", platform);
        cmd.Parameters.AddWithValue("$json", PrivacyScrubber.RedactJson(manifestJson));
        cmd.ExecuteNonQuery();
    }

    public List<ManifestBaselineRecord> GetManifestBaselines()
    {
        Initialize();
        var list = new List<ManifestBaselineRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, created_utc, platform, manifest_json
            FROM manifest_baselines
            ORDER BY created_utc DESC;
            """;
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new ManifestBaselineRecord
            {
                Id = reader.GetString(0),
                Name = reader.GetString(1),
                CreatedUtc = ParseTimestampSafe(reader.GetString(2)),
                Platform = reader.GetString(3),
                ManifestJson = reader.GetString(4)
            });
        }
        return list;
    }

    public void DeleteManifestBaseline(string id)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM manifest_baselines WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    public void AppendCleanupHistory(CleanupHistoryRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO cleanup_history (timestamp_utc, category, reclaimed_mb, items_removed, details)
            VALUES ($ts, $cat, $mb, $items, $details);
            """;
        cmd.Parameters.AddWithValue("$ts", record.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$cat", SecretRedactor.Redact(record.Category));
        cmd.Parameters.AddWithValue("$mb", record.ReclaimedMb);
        cmd.Parameters.AddWithValue("$items", record.ItemsRemoved);
        cmd.Parameters.AddWithValue("$details", SecretRedactor.Redact(record.Details));
        cmd.ExecuteNonQuery();
    }

    public List<CleanupHistoryRecord> GetRecentCleanupHistory(int limit = 50)
    {
        Initialize();
        var list = new List<CleanupHistoryRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, timestamp_utc, category, reclaimed_mb, items_removed, details
            FROM cleanup_history
            ORDER BY id DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", Math.Max(0, limit));
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new CleanupHistoryRecord
            {
                Id = reader.GetInt64(0),
                TimestampUtc = ParseTimestampSafe(reader.GetString(1)),
                Category = reader.GetString(2),
                ReclaimedMb = reader.GetDouble(3),
                ItemsRemoved = reader.GetInt32(4),
                Details = reader.GetString(5)
            });
        }
        return list;
    }

    public long AppendRollbackRecord(PackageRollbackRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO rollback_records
                (timestamp_utc, source, package_id, package_name, previous_version, new_version, rolled_back, notes, install_folder)
            VALUES
                ($ts, $src, $pid, $pname, $prev, $next, $rb, $notes, $folder);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$ts", record.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$src", SecretRedactor.Redact(record.Source));
        cmd.Parameters.AddWithValue("$pid", SecretRedactor.Redact(record.PackageId));
        cmd.Parameters.AddWithValue("$pname", SecretRedactor.Redact(record.PackageName));
        cmd.Parameters.AddWithValue("$prev", SecretRedactor.Redact(record.PreviousVersion));
        cmd.Parameters.AddWithValue("$next", SecretRedactor.Redact(record.NewVersion));
        cmd.Parameters.AddWithValue("$rb", record.RolledBack ? 1 : 0);
        cmd.Parameters.AddWithValue("$notes", SecretRedactor.Redact(record.Notes));
        AddNullable(cmd, "$folder", record.InstallFolder);
        var inserted = cmd.ExecuteScalar();
        return inserted is null or DBNull ? 0 : Convert.ToInt64(inserted, CultureInfo.InvariantCulture);
    }

    public List<PackageRollbackRecord> GetRecentRollbackRecords(int limit = 50)
    {
        Initialize();
        var list = new List<PackageRollbackRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, timestamp_utc, source, package_id, package_name, previous_version, new_version, rolled_back, notes, install_folder
            FROM rollback_records
            ORDER BY id DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", Math.Max(0, limit));
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new PackageRollbackRecord
            {
                Id = reader.GetInt64(0),
                TimestampUtc = ParseTimestampSafe(reader.GetString(1)),
                Source = reader.GetString(2),
                PackageId = reader.GetString(3),
                PackageName = reader.GetString(4),
                PreviousVersion = reader.GetString(5),
                NewVersion = reader.GetString(6),
                RolledBack = reader.GetInt32(7) == 1,
                Notes = reader.GetString(8),
                InstallFolder = reader.IsDBNull(9) ? null : reader.GetString(9)
            });
        }
        return list;
    }

    public void MarkRollbackApplied(long id, string notes)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE rollback_records
            SET rolled_back = 1, notes = $notes
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        cmd.Parameters.AddWithValue("$notes", SecretRedactor.Redact(notes));
        cmd.ExecuteNonQuery();
    }

    public void SaveDriverBackupRecord(DriverBackupRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO driver_backups (id, created_utc, backup_path, driver_count, notes)
            VALUES ($id, $ts, $path, $count, $notes);
            """;
        cmd.Parameters.AddWithValue("$id", record.Id);
        cmd.Parameters.AddWithValue("$ts", record.CreatedUtc.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$path", SecretRedactor.Redact(record.BackupPath));
        cmd.Parameters.AddWithValue("$count", record.DriverCount is { } count ? count : DBNull.Value);
        cmd.Parameters.AddWithValue("$notes", SecretRedactor.Redact(record.Notes));
        cmd.ExecuteNonQuery();
    }

    public List<DriverBackupRecord> GetDriverBackups(int limit = 25)
    {
        Initialize();
        var list = new List<DriverBackupRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, created_utc, backup_path, driver_count, notes
            FROM driver_backups
            ORDER BY created_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", Math.Max(0, limit));
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new DriverBackupRecord
            {
                Id = reader.GetString(0),
                CreatedUtc = ParseTimestampSafe(reader.GetString(1)),
                BackupPath = reader.GetString(2),
                DriverCount = reader.IsDBNull(3) ? null : reader.GetInt32(3),
                Notes = reader.GetString(4)
            });
        }
        return list;
    }

    private static DateTimeOffset ParseTimestampSafe(string raw) =>
        DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed)
            ? parsed
            : DateTimeOffset.MinValue;

    private SqliteConnection OpenConnection()
    {
        var connStr = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Pooling = false
        }.ToString();

        var conn = new SqliteConnection(connStr);
        try
        {
            conn.Open();
            using var pragma = conn.CreateCommand();
            pragma.CommandText = "PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;";
            pragma.ExecuteNonQuery();
            return conn;
        }
        catch
        {
            conn.Dispose();
            throw;
        }
    }
}
