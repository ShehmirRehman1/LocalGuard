using LocalGuard.Core.Identity;
using Microsoft.Data.Sqlite;

namespace LocalGuard.FeedBuilder;

/// <summary>One app in the public WinGet catalog. <paramref name="Makers"/> and <paramref name="Names"/> are plain forms from <see cref="AppNameKey"/>.</summary>
public sealed record CatalogApp(string Id, string Name, string Version, string? VersionInWindows, IReadOnlySet<string> Makers, IReadOnlySet<string> Names);

/// <summary>Reads the index that WinGet itself downloads (Public/index.db inside source2.msix).</summary>
public static class WinGetIndexReader
{
    public static List<CatalogApp> Read(string path)
    {
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        var makers = ReadMakers(db);

        using var command = db.CreateCommand();
        command.CommandText = "SELECT rowid, id, name, latest_version, arp_max_version FROM packages ORDER BY id";
        using var rows = command.ExecuteReader();
        var apps = new List<CatalogApp>();
        while (rows.Read())
        {
            var row = rows.GetInt64(0);
            apps.Add(Create(rows.GetString(1), rows.GetString(2), rows.GetString(3), rows.IsDBNull(4) ? null : rows.GetString(4), makers[row]));
        }

        return apps;
    }

    public static CatalogApp Create(string id, string name, string version, string? versionInWindows, IEnumerable<string> makers)
    {
        ArgumentNullException.ThrowIfNull(id);
        var parts = id.Split('.', 2);
        var makerKeys = makers.Append(parts[0]).Select(AppNameKey.OfMaker).Where(m => m.Length > 0).ToHashSet(StringComparer.Ordinal);

        // The index also has the names Windows shows, but installers put the names of bundled programs there
        var nameKeys = new[] { name, parts[^1] }.Select(AppNameKey.Of).Where(n => n.Length > 0).ToHashSet(StringComparer.Ordinal);

        // "Example Player" by Example is often recorded as example:player
        var full = AppNameKey.Of(name);
        nameKeys.UnionWith(makerKeys.Where(m => full.Length > m.Length + 2 && full.StartsWith(m, StringComparison.Ordinal)).Select(m => full[m.Length..]).ToList());
        return new CatalogApp(id, name, version, versionInWindows, makerKeys, nameKeys);
    }

    private static ILookup<long, string> ReadMakers(SqliteConnection db)
    {
        using var command = db.CreateCommand();
        command.CommandText = "SELECT package, norm_publisher FROM norm_publishers2";
        using var rows = command.ExecuteReader();
        var found = new List<(long Row, string Text)>();
        while (rows.Read()) found.Add((rows.GetInt64(0), rows.GetString(1)));
        return found.ToLookup(f => f.Row, f => f.Text);
    }
}
