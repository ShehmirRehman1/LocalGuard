using System.Globalization;
using System.Text.Json;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

public sealed class LocalGuardDb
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

    public static string GetDefaultDbPath() => Path.Combine(GetDefaultDataDirectory(), "localguard.db");

    public const int CurrentSchemaVersion = SchemaMigrator.CurrentSchemaVersion;

    public void Initialize()
    {
        if (_initialized) return;

        string? recoveryWarning = null;
        lock (_initLock)
        {
            if (_initialized) return;

            try
            {
                InitializeCore();
            }
            catch (Exception ex) when (IsCorruptDatabaseException(ex))
            {
                recoveryWarning = QuarantineCorruptDatabaseAndReinitialize();
                LastRecoveryWarning = recoveryWarning;
            }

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

    private void InitializeCore()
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
        SchemaMigrator.Migrate(conn);
    }

    private static bool IsCorruptDatabaseException(Exception ex) =>
        ex is SqliteException { SqliteErrorCode: 11 or 26 } or InvalidDataException;

    private string QuarantineCorruptDatabaseAndReinitialize()
    {
        SqliteConnection.ClearAllPools();

        var backupFileName = Path.GetFileName(DbPath);
        if (!string.Equals(DbPath, ":memory:", StringComparison.OrdinalIgnoreCase) && File.Exists(DbPath))
        {
            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
            var backupPath = $"{DbPath}.corrupt-{stamp}.bak";
            File.Move(DbPath, backupPath, overwrite: true);
            backupFileName = Path.GetFileName(backupPath);

            TryDeleteSidecar($"{DbPath}-wal");
            TryDeleteSidecar($"{DbPath}-shm");
        }

        InitializeCore();
        return $"Recovered from corrupt local database; backup saved to {backupFileName}.";
    }

    private static void TryDeleteSidecar(string sidecarPath)
    {
        try
        {
            if (File.Exists(sidecarPath)) File.Delete(sidecarPath);
        }
        catch (IOException)
        {
            // Non-fatal: stale sidecar will be ignored once primary DB is quarantined
        }
    }

    public int GetSchemaVersion()
    {
        Initialize();
        using var conn = OpenConnection();
        return SchemaMigrator.GetSchemaVersion(conn);
    }

    public void SaveSnapshot(DeviceScanSnapshot snapshot, int maxRetained = 30)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Initialize();
        var json = SecretRedactor.Redact(JsonSerializer.Serialize(snapshot, JsonOptions));

        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var insert = conn.CreateCommand())
        {
            insert.Transaction = tx;
            insert.CommandText = """
                INSERT OR REPLACE INTO scan_snapshots
                    (id, timestamp_utc, overall_status, app_count, finding_count, duration_ms, payload_json)
                VALUES
                    ($id, $ts, $status, $apps, $findings, $duration, $json);
                """;
            insert.Parameters.AddWithValue("$id", snapshot.Id);
            insert.Parameters.AddWithValue("$ts", snapshot.TimestampUtc.ToString("O", CultureInfo.InvariantCulture));
            insert.Parameters.AddWithValue("$status", (int)snapshot.OverallStatus);
            insert.Parameters.AddWithValue("$apps", snapshot.SoftwareInventory.Applications.Count);
            insert.Parameters.AddWithValue("$findings", snapshot.Findings.Count);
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

    public List<DeviceScanSnapshot> GetRecentSnapshots(int limit = 20)
    {
        Initialize();
        var results = new List<DeviceScanSnapshot>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT payload_json
            FROM scan_snapshots
            ORDER BY timestamp_utc DESC
            LIMIT $limit;
            """;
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
            catch (JsonException)
            {
                // Skip corrupted historical row without breaking newer snapshot reads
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
    }

    public List<AuditRecord> GetRecentAuditEvents(int limit = 100)
    {
        Initialize();
        var list = new List<AuditRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, timestamp_utc, source, action, target, reason, privilege_level, result, verification_status, details
            FROM audit_events
            ORDER BY id DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", Math.Max(0, limit));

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
        catch (JsonException)
        {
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

    public MaintenanceProfile GetMaintenanceProfile()
    {
        var raw = GetSetting("updates.profile")?.Trim();
        if (string.IsNullOrWhiteSpace(raw) || int.TryParse(raw, out _))
        {
            return MaintenanceProfile.Balanced;
        }
        return Enum.TryParse<MaintenanceProfile>(raw, out var profile) && Enum.IsDefined(profile)
            ? profile
            : MaintenanceProfile.Balanced;
    }

    public void SetMaintenanceProfile(MaintenanceProfile profile) =>
        SetSetting("updates.profile", profile.ToString());

    public List<PinnedPackageRecord> GetPinnedPackages()
    {
        Initialize();
        ImportLegacyPinnedPackagesIfPresent();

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

    private void ImportLegacyPinnedPackagesIfPresent()
    {
        var raw = GetSetting("updates.pinned_packages");
        if (string.IsNullOrWhiteSpace(raw)) return;

        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();
        try
        {
            var legacy = JsonSerializer.Deserialize<List<PinnedPackageRecord>>(raw, JsonOptions);
            if (legacy is not null)
            {
                foreach (var p in legacy)
                {
                    using var del = conn.CreateCommand();
                    del.Transaction = tx;
                    del.CommandText = "DELETE FROM pinned_packages WHERE lower(source) = lower($src) AND lower(package_id) = lower($pid);";
                    del.Parameters.AddWithValue("$src", p.Source);
                    del.Parameters.AddWithValue("$pid", p.PackageId);
                    del.ExecuteNonQuery();

                    using var ins = conn.CreateCommand();
                    ins.Transaction = tx;
                    ins.CommandText = """
                        INSERT OR REPLACE INTO pinned_packages (source, package_id, pinned_version, pinned_utc, reason)
                        VALUES ($src, $pid, $ver, $ts, $reason);
                        """;
                    ins.Parameters.AddWithValue("$src", SecretRedactor.Redact(p.Source));
                    ins.Parameters.AddWithValue("$pid", SecretRedactor.Redact(p.PackageId));
                    ins.Parameters.AddWithValue("$ver", SecretRedactor.Redact(p.PinnedVersion));
                    ins.Parameters.AddWithValue("$ts", p.PinnedUtc.ToString("O", CultureInfo.InvariantCulture));
                    ins.Parameters.AddWithValue("$reason", SecretRedactor.Redact(p.Reason));
                    ins.ExecuteNonQuery();
                }
            }
        }
        catch (JsonException)
        {
            // Discard unreadable legacy setting so subsequent calls do not retry infinitely
        }

        using (var delSetting = conn.CreateCommand())
        {
            delSetting.Transaction = tx;
            delSetting.CommandText = "DELETE FROM app_settings WHERE key = 'updates.pinned_packages';";
            delSetting.ExecuteNonQuery();
        }

        tx.Commit();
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
        cmd.Parameters.AddWithValue("$json", SecretRedactor.Redact(json));
        cmd.ExecuteNonQuery();
    }

    public string? GetPrivilegedHardwareProbe()
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT payload_json FROM privileged_hardware_cache WHERE id = 1;";
        var val = cmd.ExecuteScalar() as string;
        if (!string.IsNullOrWhiteSpace(val)) return val;
        return GetSetting("hardware.priv_probe_json");
    }

    public void SaveKnowledgeGraph(string snapshotId, WorkstationKnowledgeGraph graph)
    {
        ArgumentNullException.ThrowIfNull(snapshotId);
        ArgumentNullException.ThrowIfNull(graph);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();

        using (var delEdges = conn.CreateCommand())
        {
            delEdges.Transaction = tx;
            delEdges.CommandText = "DELETE FROM knowledge_edges;";
            delEdges.ExecuteNonQuery();
        }
        using (var delNodes = conn.CreateCommand())
        {
            delNodes.Transaction = tx;
            delNodes.CommandText = "DELETE FROM knowledge_nodes;";
            delNodes.ExecuteNonQuery();
        }

        foreach (var node in graph.Nodes)
        {
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR REPLACE INTO knowledge_nodes (id, snapshot_id, node_type, label, metadata_json)
                VALUES ($id, $sid, $type, $label, $meta);
                """;
            cmd.Parameters.AddWithValue("$id", node.Id);
            cmd.Parameters.AddWithValue("$sid", snapshotId);
            cmd.Parameters.AddWithValue("$type", node.NodeType);
            cmd.Parameters.AddWithValue("$label", SecretRedactor.Redact(node.Label));
            cmd.Parameters.AddWithValue("$meta", SecretRedactor.Redact(node.MetadataJson));
            cmd.ExecuteNonQuery();
        }

        foreach (var edge in graph.Edges)
        {
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO knowledge_edges (snapshot_id, source_node_id, target_node_id, relation, details)
                VALUES ($sid, $src, $dst, $rel, $det);
                """;
            cmd.Parameters.AddWithValue("$sid", snapshotId);
            cmd.Parameters.AddWithValue("$src", edge.SourceNodeId);
            cmd.Parameters.AddWithValue("$dst", edge.TargetNodeId);
            cmd.Parameters.AddWithValue("$rel", edge.Relation);
            cmd.Parameters.AddWithValue("$det", SecretRedactor.Redact(edge.Details));
            cmd.ExecuteNonQuery();
        }

        tx.Commit();
    }

    public WorkstationKnowledgeGraph GetLatestKnowledgeGraph()
    {
        Initialize();
        var graph = new WorkstationKnowledgeGraph();
        using var conn = OpenConnection();

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id, node_type, label, metadata_json FROM knowledge_nodes ORDER BY node_type, label;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                graph.Nodes.Add(new KnowledgeNode
                {
                    Id = reader.GetString(0),
                    NodeType = reader.GetString(1),
                    Label = reader.GetString(2),
                    MetadataJson = reader.GetString(3)
                });
            }
        }

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT source_node_id, target_node_id, relation, details FROM knowledge_edges ORDER BY id;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                graph.Edges.Add(new KnowledgeEdge
                {
                    SourceNodeId = reader.GetString(0),
                    TargetNodeId = reader.GetString(1),
                    Relation = reader.GetString(2),
                    Details = reader.GetString(3)
                });
            }
        }

        return graph;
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
        cmd.Parameters.AddWithValue("$json", SecretRedactor.Redact(manifestJson));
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

    public ManifestBaselineRecord? GetManifestBaseline(string id)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, name, created_utc, platform, manifest_json
            FROM manifest_baselines
            WHERE id = $id;
            """;
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        return new ManifestBaselineRecord
        {
            Id = reader.GetString(0),
            Name = reader.GetString(1),
            CreatedUtc = ParseTimestampSafe(reader.GetString(2)),
            Platform = reader.GetString(3),
            ManifestJson = reader.GetString(4)
        };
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
                (timestamp_utc, source, package_id, package_name, previous_version, new_version, rolled_back, notes)
            VALUES
                ($ts, $src, $pid, $pname, $prev, $next, $rb, $notes);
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
            SELECT id, timestamp_utc, source, package_id, package_name, previous_version, new_version, rolled_back, notes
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
                Notes = reader.GetString(8)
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
        cmd.Parameters.AddWithValue("$count", record.DriverCount);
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
                DriverCount = reader.GetInt32(3),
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
