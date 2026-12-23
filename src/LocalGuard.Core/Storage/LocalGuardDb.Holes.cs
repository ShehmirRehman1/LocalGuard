using System.Globalization;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using Microsoft.Data.Sqlite;

namespace LocalGuard.Core.Storage;

/// <summary>Remembers when each security hole was first seen on this PC, and when and why it was gone.</summary>
public sealed partial class LocalGuardDb
{
    private const int HoleHistoryDays = 365;
    private const string ToldAttacksKey = "alerts.told_attacks";

    /// <summary>Holes used by attackers that an alert already named, as "product|hole".</summary>
    public HashSet<string> GetToldAttacks() => new((GetSetting(ToldAttacksKey) ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);

    public void SetToldAttacks(IEnumerable<string> keys) => SetSetting(ToldAttacksKey, string.Join('\n', keys));

    /// <summary>
    /// Compares the open holes with what is remembered, then fills in <see cref="VulnerabilityAdvisoryMatch.FoundUtc"/>
    /// and <see cref="SecurityPosture.ClosedHoles"/>. A hole that could not be checked this time stays open.
    /// </summary>
    public void RecordHoles(SecurityPosture posture, ScanCoverage scan, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(posture);
        ArgumentNullException.ThrowIfNull(scan);
        Initialize();
        using var conn = OpenConnection();
        using var tx = conn.BeginTransaction();
        if (posture.HoleCoverage is { } coverage)
        {
            var known = ReadOpenHoles(conn, tx);
            var changes = HoleLedger.Compare(known, posture.AdvisoryMatches, coverage, HoleLedger.AreAppListsComplete(scan));
            foreach (var hole in changes.Open) SaveOpenHole(conn, tx, hole, now);
            foreach (var hole in changes.Closed) CloseHole(conn, tx, hole, now);
            DropOldHoles(conn, tx, now);

            foreach (var match in posture.AdvisoryMatches.Where(m => m.ListProductId is not null))
            {
                var dates = known.Where(h => h.ProductId == match.ListProductId && match.CveIds.Contains(h.CveId, StringComparer.OrdinalIgnoreCase)).Select(h => h.FoundUtc).ToList();
                match.FoundUtc = coverage.CheckedVersions.ContainsKey(match.ListProductId!) ? dates.Append(now).Min() : null;
            }
        }

        posture.ClosedHoles = ReadClosedHoles(conn, tx);
        tx.Commit();
    }

    private static List<KnownHole> ReadOpenHoles(SqliteConnection conn, SqliteTransaction tx)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT product_id, cve_id, product_name, versions, exploited, found_utc FROM holes WHERE closed_utc IS NULL;";
        using var reader = cmd.ExecuteReader();
        var list = new List<KnownHole>();
        while (reader.Read())
        {
            list.Add(new KnownHole(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetInt32(4) != 0) { FoundUtc = ParseTimestampSafe(reader.GetString(5)) });
        }

        return list;
    }

    private static void SaveOpenHole(SqliteConnection conn, SqliteTransaction tx, KnownHole hole, DateTimeOffset now)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO holes (product_id, cve_id, product_name, versions, exploited, found_utc)
            VALUES ($product, $cve, $name, $versions, $exploited, $now)
            ON CONFLICT (product_id, cve_id) WHERE closed_utc IS NULL DO UPDATE
            SET product_name = excluded.product_name, versions = excluded.versions, exploited = excluded.exploited;
            """;
        cmd.Parameters.AddWithValue("$product", hole.ProductId);
        cmd.Parameters.AddWithValue("$cve", hole.CveId);
        cmd.Parameters.AddWithValue("$name", hole.ProductName);
        cmd.Parameters.AddWithValue("$versions", hole.Versions);
        cmd.Parameters.AddWithValue("$exploited", hole.IsExploited ? 1 : 0);
        cmd.Parameters.AddWithValue("$now", ToStored(now));
        cmd.ExecuteNonQuery();
    }

    private static void CloseHole(SqliteConnection conn, SqliteTransaction tx, ClosedHole hole, DateTimeOffset now)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            UPDATE holes SET closed_utc = $now, closed_versions = $versions, outcome = $outcome
            WHERE product_id = $product AND cve_id = $cve AND closed_utc IS NULL;
            """;
        cmd.Parameters.AddWithValue("$now", ToStored(now));
        cmd.Parameters.AddWithValue("$versions", hole.VersionsNow);
        cmd.Parameters.AddWithValue("$outcome", (int)hole.Outcome);
        cmd.Parameters.AddWithValue("$product", hole.Hole.ProductId);
        cmd.Parameters.AddWithValue("$cve", hole.Hole.CveId);
        cmd.ExecuteNonQuery();
    }

    private static void DropOldHoles(SqliteConnection conn, SqliteTransaction tx, DateTimeOffset now)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "DELETE FROM holes WHERE closed_utc < $oldest;";
        cmd.Parameters.AddWithValue("$oldest", ToStored(now.AddDays(-HoleHistoryDays)));
        cmd.ExecuteNonQuery();
    }

    /// <summary>Holes that went away together are one entry, newest first.</summary>
    private static List<ClosedHoleGroup> ReadClosedHoles(SqliteConnection conn, SqliteTransaction tx)
    {
        using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            SELECT product_id, cve_id, product_name, versions, exploited, found_utc, closed_utc, closed_versions, outcome
            FROM holes WHERE closed_utc IS NOT NULL ORDER BY closed_utc DESC, product_name, exploited DESC, cve_id;
            """;
        using var reader = cmd.ExecuteReader();
        var groups = new Dictionary<(string Product, string Closed, int Outcome), ClosedHoleGroup>();
        while (reader.Read())
        {
            var key = (reader.GetString(0), reader.GetString(6), reader.GetInt32(8));
            var found = ParseTimestampSafe(reader.GetString(5));
            if (!groups.TryGetValue(key, out var group))
            {
                group = new ClosedHoleGroup
                {
                    ProductName = reader.GetString(2), FromVersion = reader.GetString(3), ToVersion = reader.GetString(7),
                    FoundUtc = found, ClosedUtc = ParseTimestampSafe(key.Item2), Outcome = (HoleOutcome)key.Item3
                };
                groups.Add(key, group);
            }

            if (found < group.FoundUtc) group.FoundUtc = found;
            group.CveIds.Add(reader.GetString(1));
            if (reader.GetInt32(4) != 0) group.ExploitedCveIds.Add(reader.GetString(1));
        }

        return [.. groups.Values];
    }

    private static string ToStored(DateTimeOffset time) => time.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
}
