using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.FeedBuilder;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Apps are connected with hole records only when maker, name and version numbering all fit.</summary>
public sealed class AppFinderTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 6, 0, 0, TimeSpan.Zero);

    private static CatalogApp App(string id, string name, string version, string? inWindows = null, params string[] makers) =>
        WinGetIndexReader.Create(id, name, version, inWindows, makers);

    private static List<ProductSource> Match(CatalogApp[] apps, string[] nvd, string[]? makers = null, params ProductSource[] known) => AppFinder.Match(apps, nvd, makers ?? [], known);

    [Theory]
    [InlineData("Example Tools, Inc.", "exampletools")]
    [InlineData("example_tools", "exampletools")]
    [InlineData("Acme GmbH", "acme")]
    [InlineData("shutter-project", "shutter")]
    [InlineData("Inc", "inc")]
    public void MakersAreWrittenInOneForm(string maker, string expected) => Assert.Equal(expected, AppNameKey.OfMaker(maker));

    [Fact]
    public void DifferentLanguagesStayDifferent() => Assert.NotEqual(AppNameKey.Of("Acme C++"), AppNameKey.Of("Acme C#"));

    [Fact]
    public void MakerAndNameMustBothFit()
    {
        var app = App("Acme.Player", "Acme Player", "3.0");

        Assert.Equal(["acme:player"], Assert.Single(Match([app], ["acme:player", "acme:writer", "other:player"])).Cpes);
        Assert.Empty(Match([app], ["player:player", "player_project:player"]));
        Assert.Equal(["Acme Inc./Player"], Assert.Single(Match([app], [], ["Acme Inc./Player", "Other/Player"])).MakerNames);
    }

    [Fact]
    public void AppsWrittenByHand_AreNotFoundAgain()
    {
        var byHand = new ProductSource { Id = "player", Cpes = ["acme:player@lts"], PackageIds = ["Acme.Player*"] };
        Assert.Empty(Match([App("Acme.Player.Beta", "Player", "3.0")], ["acme:player"], null, byHand));
        Assert.Empty(Match([App("Acme.PlayerNew", "Player", "3.0")], ["acme:player"], null, new ProductSource { Id = "player", Cpes = ["acme:player"], PackageIds = ["Else"] }));
    }

    [Fact]
    public void EditionsOfOneApp_ShareAnEntry()
    {
        var product = Assert.Single(Match([App("Acme.Player", "Player", "3.0"), App("Acme.Player.arm64", "Player", "3.0")], ["acme:player"]));
        Assert.Equal(("found-acme.player", "Player"), (product.Id, product.Name));
        Assert.Equal(["Acme.Player", "Acme.Player.arm64"], product.PackageIds);
        Assert.True(product.IsFound);
    }

    [Theory]
    [InlineData("3.0", null, true)]
    [InlineData("2.0", null, true)]
    [InlineData("1.9", null, false)] // The newest version would be called vulnerable, or the numbering is another one
    [InlineData("2024.1", "24.1", false)] // Windows shows another numbering than the catalog
    [InlineData("latest", null, false)]
    public void AnAppIsKept_OnlyWhenItsNewestVersionFitsTheRecords(string newest, string? inWindows, bool expected)
    {
        var app = App("Acme.Player", "Player", newest, inWindows);
        var products = Match([app], ["acme:player"]);
        var feed = new HoleFeed { Products = [Entry(products[0], new HoleRange { Before = "2.0", Ids = ["CVE-2026-0001"] })] };

        Assert.Equal(expected, AppFinder.KeepSensible(products, feed, [app]).Count == 1);
    }

    [Fact]
    public void AnAppWithoutUsableRecords_IsDropped()
    {
        var app = App("Acme.Player", "Player", "3.0");
        var products = Match([app], ["acme:player"]);
        Assert.Empty(AppFinder.KeepSensible(products, new HoleFeed { Products = [Entry(products[0])] }, [app]));
    }

    [Fact]
    public void EarlierEntries_StayWithTheirId()
    {
        ProductSource Found(string id, params string[] packages) => new() { Id = id, PackageIds = [.. packages], Cpes = [$"cpe:{id}"], IsFound = true };

        var merged = AppFinder.Merge([Found("found-a", "Acme.A"), Found("found-gone", "Acme.Gone")], [Found("found-a2", "Acme.A", "Acme.A2", "Acme.Gone"), Found("found-new", "Acme.New")]);

        Assert.Equal(["found-a", "found-gone", "found-new"], merged.Select(p => p.Id));
        Assert.Equal(["Acme.A", "Acme.A2"], merged[0].PackageIds);
        Assert.Equal(["cpe:found-a", "cpe:found-a2"], merged[0].Cpes);
    }

    [Theory]
    [InlineData("Player", "Acme Inc.", true)]
    [InlineData("Player 1.0 (x64)", "Acme", true)]
    [InlineData("Player Studio", "Acme", false)]
    [InlineData("Player", "Somebody Else", false)]
    [InlineData("Player", null, false)]
    public void OnThePc_ANameCountsOnlyTogetherWithItsMaker(string name, string? publisher, bool expected)
    {
        var app = new InstalledApplication { Name = name, Publisher = publisher, PackageId = "{1111}", Version = "1.0", Source = "WindowsRegistry" };
        var match = HoleMatcher.Evaluate(new SoftwareInventory { Applications = [app] }, PlayerFeed("2.0")).Matches;

        Assert.Equal(expected, match.Count == 1);
        if (expected) Assert.Equal(HoleMatcher.FoundSourceName, match[0].Source);
    }

    [Theory]
    [InlineData("2026.2", "2026.2.3.7", 0, 1)] // Can be 2026.2.3.7 itself
    [InlineData("2026.1", "2026.2.3.7", 1, 0)]
    [InlineData("2026.2", "2026.2.0", 0, 0)]
    public void AShortenedVersion_IsNotCalledVulnerable(string installed, string fixedIn, int holes, int unreadable)
    {
        var app = new InstalledApplication { Name = "Player", PackageId = "Acme.Player", Version = installed, Source = "WinGet" };
        var result = HoleMatcher.Evaluate(new SoftwareInventory { Applications = [app] }, PlayerFeed(fixedIn));

        Assert.Equal((holes, unreadable), (result.Matches.Count, result.Coverage.AppsWithUnreadableVersion.Count));
    }

    [Fact]
    public void TheCatalogIndex_IsRead()
    {
        var path = Path.Combine(Path.GetTempPath(), $"lg-index-{Guid.NewGuid():N}.db");
        try
        {
            using (var db = new SqliteConnection($"Data Source={path};Pooling=False"))
            {
                db.Open();
                using var command = db.CreateCommand();
                command.CommandText = """
                    CREATE TABLE packages(rowid INTEGER PRIMARY KEY, id TEXT, name TEXT, moniker TEXT, latest_version TEXT, arp_min_version TEXT, arp_max_version TEXT, hash BLOB);
                    CREATE TABLE norm_publishers2(norm_publisher TEXT, package INT64);
                    INSERT INTO packages VALUES (7, 'Tool.Player', 'Acme Player', NULL, '3.0', '3.0.0', '3.0.1', NULL);
                    INSERT INTO norm_publishers2 VALUES ('acme', 7);
                    """;
                command.ExecuteNonQuery();
            }

            var app = Assert.Single(WinGetIndexReader.Read(path));
            Assert.Equal(("Tool.Player", "3.0", "3.0.1"), (app.Id, app.Version, app.VersionInWindows));
            Assert.Superset(new HashSet<string> { "acme", "tool" }, app.Makers.ToHashSet());
            Assert.Superset(new HashSet<string> { "acmeplayer", "player" }, app.Names.ToHashSet());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void TheShippedFile_IsConsistent()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "LocalGuard.sln"))) root = Path.GetDirectoryName(root)!;
        var folder = Path.Combine(root, "data", "advisories");
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var byHand = JsonSerializer.Deserialize<List<ProductSource>>(File.ReadAllText(Path.Combine(folder, "products.json")), options)!;
        var found = JsonSerializer.Deserialize<List<ProductSource>>(File.ReadAllText(Path.Combine(folder, "products-found.json")), options)!;

        Assert.True(found.Count > 500, $"Only {found.Count} apps were found");
        Assert.All(found, p =>
        {
            Assert.True(p.IsFound);
            Assert.StartsWith(AppFinder.IdPrefix, p.Id, StringComparison.Ordinal);
            Assert.NotEmpty(p.PackageIds);
            Assert.NotEmpty(p.Makers);
            Assert.NotEmpty(p.Cpes.Concat(p.MakerNames));
            Assert.Empty(p.NamePrefixes); // A bare name is not enough for an app no person has checked
        });
        var rejected = JsonSerializer.Deserialize<List<RejectedApp>>(File.ReadAllText(Path.Combine(folder, "products-rejected.json")), options)!;
        Assert.All(rejected, r => Assert.NotEmpty(r.Reason));
        Assert.Empty(found.SelectMany(p => p.PackageIds).Intersect(rejected.Select(r => r.Id), StringComparer.OrdinalIgnoreCase));
        var all = byHand.Concat(found).ToList();
        Assert.Equal(all.Count, all.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count());
        var ids = all.SelectMany(p => p.PackageIds).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    private static HoleProduct Entry(ProductSource source, params HoleRange[] holes)
    {
        var entry = source.ToFeedProduct();
        entry.Holes = [.. holes];
        return entry;
    }

    private static HoleFeed PlayerFeed(string fixedIn) => new()
    {
        GeneratedUtc = Now,
        Products =
        [
            new HoleProduct
            {
                Id = "found-acme.player", Name = "Player", PackageIds = ["Acme.Player"], ExactNames = ["Player"], Makers = ["acme"], IsFound = true,
                Holes = [new HoleRange { Before = fixedIn, Ids = ["CVE-2026-0001"], Severity = FindingSeverity.High }]
            }
        ]
    };
}
