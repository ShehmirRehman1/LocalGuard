using System.Globalization;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

/// <summary>
/// The one database layout. There are no upgrade steps: change the tables here and raise <see cref="Version"/>,
/// and a file with any other version is deleted and a new one is created.
/// </summary>
public static class DatabaseSchema
{
    public const int Version = 13;

    private const string Tables = """
        CREATE TABLE scan_snapshots (
            id TEXT PRIMARY KEY,
            timestamp_utc TEXT NOT NULL,
            overall_status INTEGER NOT NULL,
            app_count INTEGER NOT NULL,
            finding_count INTEGER NOT NULL,
            points INTEGER NOT NULL,
            duration_ms INTEGER NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE INDEX idx_scan_snapshots_ts
            ON scan_snapshots (timestamp_utc DESC);

        CREATE TABLE audit_events (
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

        CREATE INDEX idx_audit_events_ts
            ON audit_events (id DESC);

        CREATE TABLE app_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_utc TEXT NOT NULL
        );

        CREATE TABLE manifest_baselines (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_utc TEXT NOT NULL,
            platform TEXT NOT NULL,
            manifest_json TEXT NOT NULL
        );

        CREATE INDEX idx_manifest_baselines_ts
            ON manifest_baselines (created_utc DESC);

        CREATE TABLE cleanup_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            category TEXT NOT NULL,
            reclaimed_mb REAL NOT NULL,
            items_removed INTEGER NOT NULL,
            details TEXT NOT NULL
        );

        CREATE INDEX idx_cleanup_history_ts
            ON cleanup_history (id DESC);

        CREATE TABLE rollback_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            source TEXT NOT NULL,
            package_id TEXT NOT NULL,
            package_name TEXT NOT NULL,
            previous_version TEXT NOT NULL,
            new_version TEXT NOT NULL,
            rolled_back INTEGER NOT NULL DEFAULT 0,
            notes TEXT NOT NULL,
            install_folder TEXT NULL
        );

        CREATE INDEX idx_rollback_records_ts
            ON rollback_records (id DESC);

        CREATE TABLE driver_backups (
            id TEXT PRIMARY KEY,
            created_utc TEXT NOT NULL,
            backup_path TEXT NOT NULL,
            driver_count INTEGER,
            notes TEXT NOT NULL
        );

        CREATE INDEX idx_driver_backups_ts
            ON driver_backups (created_utc DESC);

        -- No longer used. It goes with the next change that needs a new Version, because that starts the file again and loses the saved scans.
        CREATE TABLE pinned_packages (
            source TEXT NOT NULL COLLATE NOCASE,
            package_id TEXT NOT NULL COLLATE NOCASE,
            pinned_version TEXT NOT NULL,
            pinned_utc TEXT NOT NULL,
            reason TEXT NOT NULL,
            PRIMARY KEY (source, package_id)
        );

        CREATE TABLE privileged_hardware_cache (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            captured_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE skipped_versions (
            source TEXT NOT NULL COLLATE NOCASE,
            package_id TEXT NOT NULL COLLATE NOCASE,
            skipped_version TEXT NOT NULL,
            skipped_utc TEXT NOT NULL,
            PRIMARY KEY (source, package_id)
        );

        CREATE TABLE protection_undo (
            setting_id TEXT PRIMARY KEY,
            previous_value TEXT NOT NULL,
            changed_utc TEXT NOT NULL
        );

        CREATE TABLE tracked_updates (
            source TEXT NOT NULL COLLATE NOCASE,
            package_id TEXT NOT NULL COLLATE NOCASE,
            version TEXT NOT NULL,
            first_seen_utc TEXT NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            does_not_start INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (source, package_id)
        );

        CREATE TABLE drive_health (
            drive_key TEXT NOT NULL,
            day TEXT NOT NULL,
            taken_utc TEXT NOT NULL,
            name TEXT NOT NULL,
            wear_percent INTEGER,
            temperature_c INTEGER,
            power_on_hours INTEGER,
            uncorrected_errors INTEGER,
            spare_percent INTEGER,
            drive_warning INTEGER NOT NULL,
            PRIMARY KEY (drive_key, day)
        );

        CREATE TABLE holes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            product_name TEXT NOT NULL,
            versions TEXT NOT NULL,
            exploited INTEGER NOT NULL,
            found_utc TEXT NOT NULL,
            closed_utc TEXT,
            closed_versions TEXT NOT NULL DEFAULT '',
            outcome INTEGER NOT NULL DEFAULT 0
        );

        CREATE UNIQUE INDEX idx_holes_open
            ON holes (product_id, cve_id) WHERE closed_utc IS NULL;

        CREATE TABLE network_known (
            scope TEXT NOT NULL,
            kind TEXT NOT NULL,
            item TEXT NOT NULL,
            value TEXT NOT NULL,
            first_seen_utc TEXT NOT NULL,
            is_accepted INTEGER NOT NULL,
            PRIMARY KEY (scope, kind, item)
        );
        """;

    /// <summary>Creates the tables in a new file. Returns false when the file has a different layout.</summary>
    public static bool TryPrepare(SqliteConnection conn)
    {
        ArgumentNullException.ThrowIfNull(conn);
        using var transaction = conn.BeginTransaction(deferred: false);
        var version = ReadNumber(conn, transaction, "PRAGMA user_version;");
        if (version == Version) return true;
        if (version != 0 || ReadNumber(conn, transaction, "SELECT COUNT(*) FROM sqlite_master;") != 0) return false;

        CreateTables(conn, transaction);
        transaction.Commit();
        return true;
    }

    /// <summary>The number is stamped from <see cref="Version"/>, so the file can never disagree with the code that made it.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities", Justification = "Built only from the constants in this class.")]
    private static void CreateTables(SqliteConnection conn, SqliteTransaction transaction)
    {
        using var create = conn.CreateCommand();
        create.Transaction = transaction;
        create.CommandText = string.Create(CultureInfo.InvariantCulture, $"{Tables}{Environment.NewLine}PRAGMA user_version = {Version};");
        create.ExecuteNonQuery();
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities", Justification = "Only called with the two constant queries above.")]
    private static long ReadNumber(SqliteConnection conn, SqliteTransaction transaction, string sql)
    {
        using var read = conn.CreateCommand();
        read.Transaction = transaction;
        read.CommandText = sql;
        return Convert.ToInt64(read.ExecuteScalar(), CultureInfo.InvariantCulture);
    }
}
