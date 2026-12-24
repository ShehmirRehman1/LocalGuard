using System.Globalization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

/// <summary>What LocalGuard remembers between scans: offered versions, failed installs, and drive health.</summary>
public sealed partial class LocalGuardDb
{
    private const string CleaningKey = "cleaning.choices";
    private const string WaitDaysKey = "updates.wait_days";
    private const string AllowMeteredKey = "updates.scheduled_on_metered";
    private const string CloseOpenAppsKey = "updates.close_open_apps";
    private const string OpenToTestKey = "updates.open_to_test";
    private const string GoBackKey = "updates.go_back_when_broken";
    private const string RestorePointKey = "updates.restore_point_first";
    private const string CleanUpKey = "updates.clean_up_afterwards";
    private const string LeftOutKey = "updates.sources_left_out";
    private const string PlannedOnlineKey = "planned.look_online";
    private const string PlannedTellKey = "planned.tell";
    private const int MaxErrorLength = 300;

    public int GetUpdateWaitDays() =>
        int.TryParse(GetSetting(WaitDaysKey), NumberStyles.None, CultureInfo.InvariantCulture, out var days) && UpdateHoldRules.WaitDayOptions.Contains(days)
            ? days
            : UpdateHoldRules.DefaultWaitDays;

    public void SetUpdateWaitDays(int days) => SetSetting(WaitDaysKey, days.ToString(CultureInfo.InvariantCulture));

    public bool GetAllowScheduledUpdatesOnMetered() => string.Equals(GetSetting(AllowMeteredKey), "true", StringComparison.OrdinalIgnoreCase);

    public void SetAllowScheduledUpdatesOnMetered(bool allow) => SetSetting(AllowMeteredKey, allow ? "true" : "false");

    public bool GetCloseOpenAppsForUpdates() => string.Equals(GetSetting(CloseOpenAppsKey), "true", StringComparison.OrdinalIgnoreCase);

    public void SetCloseOpenAppsForUpdates(bool close) => SetSetting(CloseOpenAppsKey, close ? "true" : "false");

    public bool GetOpenToTestAfterUpdates() => string.Equals(GetSetting(OpenToTestKey), "true", StringComparison.OrdinalIgnoreCase);

    public void SetOpenToTestAfterUpdates(bool open) => SetSetting(OpenToTestKey, open ? "true" : "false");

    public bool GetGoBackWhenBroken() => !string.Equals(GetSetting(GoBackKey), "false", StringComparison.OrdinalIgnoreCase);

    public void SetGoBackWhenBroken(bool goBack) => SetSetting(GoBackKey, goBack ? "true" : "false");

    public bool GetRestorePointFirst() => !string.Equals(GetSetting(RestorePointKey), "false", StringComparison.OrdinalIgnoreCase);

    public void SetRestorePointFirst(bool make) => SetSetting(RestorePointKey, make ? "true" : "false");

    /// <summary>What a person ticked or unticked for cleaning. Everything else keeps what LocalGuard suggests.</summary>
    public Dictionary<string, bool> GetCleaningChoices() =>
        (GetSetting(CleaningKey) ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries).ToDictionary(line => line[1..], line => line[0] == '+', StringComparer.OrdinalIgnoreCase);

    public void SetCleaningChoice(string id, bool clean)
    {
        var choices = GetCleaningChoices();
        choices[id] = clean;
        SetSetting(CleaningKey, string.Join('\n', choices.OrderBy(c => c.Key, StringComparer.Ordinal).Select(c => $"{(c.Value ? '+' : '-')}{c.Key}")));
    }

    /// <summary>Puts the person's own choices into a scan. What cannot be cleaned stays out.</summary>
    public void ApplyCleaningChoices(IEnumerable<CacheFootprintItem> places)
    {
        ArgumentNullException.ThrowIfNull(places);
        var choices = GetCleaningChoices();
        foreach (var place in places.Where(p => p.IsSafeCache && choices.ContainsKey(p.CategoryId))) place.IsSelectedForCleanup = choices[place.CategoryId];
    }

    /// <summary>Empties the ticked caches after a run of updates.</summary>
    public bool GetCleanUpAfterUpdates() => string.Equals(GetSetting(CleanUpKey), "true", StringComparison.OrdinalIgnoreCase);

    public void SetCleanUpAfterUpdates(bool clean) => SetSetting(CleanUpKey, clean ? "true" : "false");

    /// <summary>Package managers whose updates the person does not want. The ones left out are kept and not the wanted ones, so a new one is never forgotten.</summary>
    public IReadOnlyList<string> GetUpdateSourcesLeftOut() => (GetSetting(LeftOutKey) ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries);

    public void SetUpdateSourcesLeftOut(IEnumerable<string> sources) => SetSetting(LeftOutKey, string.Join('\n', sources.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)));

    /// <summary>A planned scan also asks for newer versions.</summary>
    public bool GetPlannedScansLookOnline() => !string.Equals(GetSetting(PlannedOnlineKey), "false", StringComparison.OrdinalIgnoreCase);

    public void SetPlannedScansLookOnline(bool online) => SetSetting(PlannedOnlineKey, online ? "true" : "false");

    /// <summary>A planned run shows a Windows message when it found something.</summary>
    public bool GetTellAfterPlannedRuns() => !string.Equals(GetSetting(PlannedTellKey), "false", StringComparison.OrdinalIgnoreCase);

    public void SetTellAfterPlannedRuns(bool tell) => SetSetting(PlannedTellKey, tell ? "true" : "false");

    public UpdateHoldRules GetUpdateHoldRules() => new(GetUpdateWaitDays(), GetTrackedUpdates());

    /// <summary>Notes the first day each version was offered. A newer version starts over, including its failure count.</summary>
    public void TrackUpdates(IEnumerable<PendingUpdateItem> updates, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(updates);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();
        foreach (var update in updates.Where(u => !string.IsNullOrWhiteSpace(u.Id)).DistinctBy(u => $"{UpdatePlanner.NormalizeSourcePrefix(u.Source)}|{u.Id.Trim()}", StringComparer.OrdinalIgnoreCase))
        {
            using var cmd = TrackingCommand(conn, tx, """
                INSERT INTO tracked_updates (source, package_id, version, first_seen_utc)
                VALUES ($src, $pid, $ver, $now)
                ON CONFLICT (source, package_id) DO UPDATE
                SET version = excluded.version, first_seen_utc = excluded.first_seen_utc, failures = 0, last_error = '', does_not_start = 0
                WHERE version <> excluded.version;
                """, update, now);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public void RecordUpdateFailure(PendingUpdateItem update, string error, DateTimeOffset now) => RecordFailure(update, error, doesNotStart: false, now);

    /// <summary>Remembers that the app does not start with this version, so that it is not installed again by itself.</summary>
    public void RecordBrokenUpdate(PendingUpdateItem update, string problem, DateTimeOffset now) => RecordFailure(update, problem, doesNotStart: true, now);

    private void RecordFailure(PendingUpdateItem update, string error, bool doesNotStart, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(update);
        var clean = SecretRedactor.Redact(error ?? string.Empty).ReplaceLineEndings(" ").Trim();
        if (clean.Length > MaxErrorLength) clean = $"{clean[..MaxErrorLength]}…";
        Initialize();
        using var conn = OpenConnection();
        using var cmd = TrackingCommand(conn, null, """
            INSERT INTO tracked_updates (source, package_id, version, first_seen_utc, failures, last_error, does_not_start)
            VALUES ($src, $pid, $ver, $now, 1, $err, $broken)
            ON CONFLICT (source, package_id) DO UPDATE
            SET failures = CASE WHEN version = excluded.version THEN failures + 1 ELSE 1 END,
                first_seen_utc = CASE WHEN version = excluded.version THEN first_seen_utc ELSE excluded.first_seen_utc END,
                version = excluded.version,
                last_error = excluded.last_error,
                does_not_start = excluded.does_not_start;
            """, update, now);
        cmd.Parameters.AddWithValue("$err", clean);
        cmd.Parameters.AddWithValue("$broken", doesNotStart ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    public void ClearUpdateFailures(string source, string packageId)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(packageId);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE tracked_updates SET failures = 0, last_error = '', does_not_start = 0 WHERE source = $src AND package_id = $pid;";
        cmd.Parameters.AddWithValue("$src", UpdatePlanner.NormalizeSourcePrefix(source));
        cmd.Parameters.AddWithValue("$pid", packageId.Trim());
        cmd.ExecuteNonQuery();
    }

    public List<TrackedUpdateRecord> GetTrackedUpdates()
    {
        Initialize();
        var list = new List<TrackedUpdateRecord>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT source, package_id, version, first_seen_utc, failures, last_error, does_not_start FROM tracked_updates;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new TrackedUpdateRecord
            {
                Source = reader.GetString(0),
                PackageId = reader.GetString(1),
                Version = reader.GetString(2),
                FirstSeenUtc = ParseTimestampSafe(reader.GetString(3)),
                Failures = reader.GetInt32(4),
                LastError = reader.GetString(5),
                DoesNotStart = reader.GetInt32(6) != 0
            });
        }
        return list;
    }

    /// <summary>Keeps the newest reading of each day per drive, for three years.</summary>
    public void SaveDriveReadings(IEnumerable<DriveHealthReading> readings)
    {
        ArgumentNullException.ThrowIfNull(readings);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();
        foreach (var r in readings)
        {
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO drive_health (drive_key, day, taken_utc, name, wear_percent, temperature_c, power_on_hours, uncorrected_errors, spare_percent, drive_warning)
                VALUES ($key, $day, $taken, $name, $wear, $temp, $hours, $errors, $spare, $warning)
                ON CONFLICT (drive_key, day) DO UPDATE
                SET taken_utc = excluded.taken_utc, name = excluded.name, wear_percent = excluded.wear_percent, temperature_c = excluded.temperature_c,
                    power_on_hours = excluded.power_on_hours, uncorrected_errors = excluded.uncorrected_errors,
                    spare_percent = excluded.spare_percent, drive_warning = excluded.drive_warning
                WHERE excluded.taken_utc >= taken_utc;
                """;
            var taken = r.TakenUtc.ToUniversalTime();
            cmd.Parameters.AddWithValue("$key", r.DriveKey);
            cmd.Parameters.AddWithValue("$day", taken.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$taken", taken.ToString("O", CultureInfo.InvariantCulture));
            cmd.Parameters.AddWithValue("$name", r.Name);
            AddNullable(cmd, "$wear", r.WearPercent);
            AddNullable(cmd, "$temp", r.TemperatureCelsius);
            AddNullable(cmd, "$hours", r.PowerOnHours);
            AddNullable(cmd, "$errors", r.UncorrectedErrors);
            AddNullable(cmd, "$spare", r.SparePercent);
            cmd.Parameters.AddWithValue("$warning", r.HasDriveWarning ? 1 : 0);
            cmd.ExecuteNonQuery();
        }

        using var prune = conn.CreateCommand();
        prune.Transaction = tx;
        prune.CommandText = "DELETE FROM drive_health WHERE day < date((SELECT MAX(day) FROM drive_health), '-3 years');";
        prune.ExecuteNonQuery();
        tx.Commit();
    }

    /// <summary>All stored readings, grouped by drive and oldest first.</summary>
    public List<DriveHealthReading> GetDriveReadings()
    {
        Initialize();
        var list = new List<DriveHealthReading>();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT drive_key, taken_utc, name, wear_percent, temperature_c, power_on_hours, uncorrected_errors, spare_percent, drive_warning
            FROM drive_health ORDER BY drive_key, day;
            """;
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(new DriveHealthReading
            {
                DriveKey = reader.GetString(0),
                TakenUtc = ParseTimestampSafe(reader.GetString(1)),
                Name = reader.GetString(2),
                WearPercent = reader.IsDBNull(3) ? null : reader.GetInt32(3),
                TemperatureCelsius = reader.IsDBNull(4) ? null : reader.GetInt32(4),
                PowerOnHours = reader.IsDBNull(5) ? null : reader.GetInt64(5),
                UncorrectedErrors = reader.IsDBNull(6) ? null : reader.GetInt64(6),
                SparePercent = reader.IsDBNull(7) ? null : reader.GetInt32(7),
                HasDriveWarning = reader.GetInt32(8) != 0
            });
        }
        return list;
    }

    private static void AddNullable(SqliteCommand cmd, string name, object? value) => cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);

    private static SqliteCommand TrackingCommand(SqliteConnection conn, SqliteTransaction? tx, string constantSql, PendingUpdateItem update, DateTimeOffset now)
    {
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
#pragma warning disable CA2100 // Only the two constant statements above are passed in; all values are parameters
        cmd.CommandText = constantSql;
#pragma warning restore CA2100
        cmd.Parameters.AddWithValue("$src", UpdatePlanner.NormalizeSourcePrefix(update.Source));
        cmd.Parameters.AddWithValue("$pid", update.Id.Trim());
        cmd.Parameters.AddWithValue("$ver", update.AvailableVersion.Trim());
        cmd.Parameters.AddWithValue("$now", now.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        return cmd;
    }
}
