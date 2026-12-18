using System.Globalization;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

/// <summary>
/// Forward-only, idempotent SQLite schema migrator that upgrades older databases safely
/// without discarding prior user snapshots, settings, or audit history.
/// </summary>
public static class SchemaMigrator
{
    public const int CurrentSchemaVersion = 5;

    public static void Migrate(SqliteConnection conn)
    {
        ArgumentNullException.ThrowIfNull(conn);

        using (var begin = conn.CreateCommand())
        {
            begin.CommandText = "BEGIN IMMEDIATE;";
            begin.ExecuteNonQuery();
        }

        try
        {
            using (var ensureLog = conn.CreateCommand())
            {
                ensureLog.CommandText = """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        applied_utc TEXT NOT NULL,
                        description TEXT NOT NULL
                    );
                    """;
                ensureLog.ExecuteNonQuery();
            }

            var applied = new HashSet<int>();
            using (var read = conn.CreateCommand())
            {
                read.CommandText = "SELECT version FROM schema_migrations;";
                using var reader = read.ExecuteReader();
                while (reader.Read())
                {
                    applied.Add(reader.GetInt32(0));
                }
            }

            if (!applied.Contains(1))
            {
                ApplyMigration(conn, 1, "Initial v1 tables: scan_snapshots, audit_events, app_settings");
            }

            if (!applied.Contains(2))
            {
                ApplyMigration(conn, 2, "Milestone 3: manifest_baselines and cleanup_history tables");
            }

            if (!applied.Contains(3))
            {
                ApplyMigration(conn, 3, "Milestone 4: rollback_records and driver_backups tables");
            }

            if (!applied.Contains(4))
            {
                ApplyMigration(conn, 4, "Phase C v0.5.0: pinned_packages, knowledge_nodes, knowledge_edges, and privileged_hardware_cache tables");
            }

            if (!applied.Contains(5))
            {
                ApplyMigration(conn, 5, "Phase E v0.6.0: skipped_versions table for per-version ignore rules");
            }

            // Never downgrade PRAGMA user_version if a newer schema opens safely
            var existingUserVersion = GetSchemaVersion(conn);
            if (existingUserVersion < CurrentSchemaVersion)
            {
                using var setUserVer = conn.CreateCommand();
                setUserVer.CommandText = "PRAGMA user_version = 5;";
                setUserVer.ExecuteNonQuery();
            }

            using var commit = conn.CreateCommand();
            commit.CommandText = "COMMIT;";
            commit.ExecuteNonQuery();
        }
        catch
        {
            try
            {
                using var rollback = conn.CreateCommand();
                rollback.CommandText = "ROLLBACK;";
                rollback.ExecuteNonQuery();
            }
            catch
            {
                // Connection may already be closed
            }
            throw;
        }
    }

    public static int GetSchemaVersion(SqliteConnection conn)
    {
        ArgumentNullException.ThrowIfNull(conn);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA user_version;";
        var result = cmd.ExecuteScalar();
        return result is null or DBNull ? 0 : Convert.ToInt32(result, CultureInfo.InvariantCulture);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Security",
        "CA2100:Review SQL queries for security vulnerabilities",
        Justification = "DDL migration statements are compile-time static constants selected by integer version.")]
    private static void ApplyMigration(SqliteConnection conn, int version, string description)
    {
        using (var ddl = conn.CreateCommand())
        {
            ddl.CommandText = version switch
            {
                1 => """
                    CREATE TABLE IF NOT EXISTS scan_snapshots (
                        id TEXT PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        overall_status INTEGER NOT NULL,
                        app_count INTEGER NOT NULL,
                        finding_count INTEGER NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_scan_snapshots_ts
                        ON scan_snapshots (timestamp_utc DESC);

                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        source TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        privilege_level TEXT NOT NULL,
                        result TEXT NOT NULL,
                        verification_status TEXT NOT NULL,
                        details TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_events_ts
                        ON audit_events (id DESC);

                    CREATE TABLE IF NOT EXISTS app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_utc TEXT NOT NULL
                    );
                    """,
                2 => """
                    CREATE TABLE IF NOT EXISTS manifest_baselines (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        created_utc TEXT NOT NULL,
                        platform TEXT NOT NULL,
                        manifest_json TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_manifest_baselines_ts
                        ON manifest_baselines (created_utc DESC);

                    CREATE TABLE IF NOT EXISTS cleanup_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        category TEXT NOT NULL,
                        reclaimed_mb REAL NOT NULL,
                        items_removed INTEGER NOT NULL,
                        details TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_cleanup_history_ts
                        ON cleanup_history (id DESC);
                    """,
                3 => """
                    CREATE TABLE IF NOT EXISTS rollback_records (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        source TEXT NOT NULL,
                        package_id TEXT NOT NULL,
                        package_name TEXT NOT NULL,
                        previous_version TEXT NOT NULL,
                        new_version TEXT NOT NULL,
                        rolled_back INTEGER NOT NULL DEFAULT 0,
                        notes TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_rollback_records_ts
                        ON rollback_records (id DESC);

                    CREATE TABLE IF NOT EXISTS driver_backups (
                        id TEXT PRIMARY KEY,
                        created_utc TEXT NOT NULL,
                        backup_path TEXT NOT NULL,
                        driver_count INTEGER NOT NULL,
                        notes TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_driver_backups_ts
                        ON driver_backups (created_utc DESC);
                    """,
                4 => """
                    CREATE TABLE IF NOT EXISTS pinned_packages (
                        source TEXT NOT NULL COLLATE NOCASE,
                        package_id TEXT NOT NULL COLLATE NOCASE,
                        pinned_version TEXT NOT NULL,
                        pinned_utc TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        PRIMARY KEY (source, package_id)
                    );

                    CREATE TABLE IF NOT EXISTS knowledge_nodes (
                        id TEXT PRIMARY KEY,
                        snapshot_id TEXT NOT NULL,
                        node_type TEXT NOT NULL,
                        label TEXT NOT NULL,
                        metadata_json TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS knowledge_edges (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        snapshot_id TEXT NOT NULL,
                        source_node_id TEXT NOT NULL,
                        target_node_id TEXT NOT NULL,
                        relation TEXT NOT NULL,
                        details TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_knowledge_edges_snap
                        ON knowledge_edges (snapshot_id);

                    CREATE TABLE IF NOT EXISTS privileged_hardware_cache (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        captured_utc TEXT NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    """,
                5 => """
                    CREATE TABLE IF NOT EXISTS skipped_versions (
                        source TEXT NOT NULL COLLATE NOCASE,
                        package_id TEXT NOT NULL COLLATE NOCASE,
                        skipped_version TEXT NOT NULL,
                        skipped_utc TEXT NOT NULL,
                        PRIMARY KEY (source, package_id)
                    );
                    """,
                _ => throw new ArgumentOutOfRangeException(nameof(version), version, "Unsupported migration version.")
            };
            ddl.ExecuteNonQuery();
        }

        using var rec = conn.CreateCommand();
        rec.CommandText = """
            INSERT OR REPLACE INTO schema_migrations (version, applied_utc, description)
            VALUES ($ver, $ts, $desc);
            """;
        rec.Parameters.AddWithValue("$ver", version);
        rec.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        rec.Parameters.AddWithValue("$desc", description);
        rec.ExecuteNonQuery();
    }
}
