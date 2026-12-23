using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

public sealed class HoleHistoryTests : IDisposable
{
    private static readonly DateTimeOffset Day1 = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-hole-history-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;

    public HoleHistoryTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "app.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch (IOException) { /* temp folder, best effort */ }
    }

    private static HoleFeed Feed(params string[] ids) => new()
    {
        GeneratedUtc = Day1,
        Products =
        [
            new HoleProduct
            {
                Id = "archiver", Name = "Archiver", PackageIds = ["Acme.Archiver"], NamePrefixes = ["Archiver"],
                Holes = [new HoleRange { Before = "2.0", Ids = [.. ids], Exploited = [ids[0]], Severity = FindingSeverity.High }, new HoleRange { Before = "0.1", Ids = ["CVE-2020-0001"] }]
            },
            new HoleProduct { Id = "windows-new", Name = "Windows 11", OsBuild = 26300, Holes = [new HoleRange { Before = "10.0.26300.300", Ids = ["CVE-2026-0900"], Severity = FindingSeverity.High }] },
            new HoleProduct { Id = "windows-old", Name = "Windows 11 (older)", OsBuild = 26100, Holes = [new HoleRange { Before = "10.0.26100.500", Ids = ["CVE-2026-0800"], Severity = FindingSeverity.High }] }
        ]
    };

    private static InstalledApplication App(string version, string name = "Archiver", string? id = "Acme.Archiver") => new() { Name = name, PackageId = id, Version = version, Source = "WinGet" };

    private SecurityPosture Scan(int day, HoleFeed feed, ScanCoverage? coverage = null, params InstalledApplication[] apps)
    {
        var result = HoleMatcher.Evaluate(new SoftwareInventory { Applications = [.. apps] }, feed);
        var posture = new SecurityPosture { AdvisoryMatches = result.Matches, HoleCoverage = result.Coverage };
        _db.RecordHoles(posture, coverage ?? new ScanCoverage(), Day1.AddDays(day));
        return posture;
    }

    [Fact]
    public void AnUpdateThatClosesHoles_IsRememberedWithBothVersionsAndDates()
    {
        var feed = Feed("CVE-2026-0001", "CVE-2026-0002");
        var before = Scan(0, feed, null, App("1.0"));
        Assert.Equal(Day1, Assert.Single(before.AdvisoryMatches).FoundUtc);
        Assert.Empty(before.ClosedHoles);

        Assert.Equal(Day1, Assert.Single(Scan(3, feed, null, App("1.5")).AdvisoryMatches).FoundUtc);

        var closed = Assert.Single(Scan(5, feed, null, App("2.0")).ClosedHoles);
        Assert.Equal(("Archiver", "1.5", "2.0"), (closed.ProductName, closed.FromVersion, closed.ToVersion));
        Assert.Equal((Day1, Day1.AddDays(5)), (closed.FoundUtc, closed.ClosedUtc));
        Assert.Equal(HoleOutcome.VersionChanged, closed.Outcome);
        Assert.Equal(["CVE-2026-0001", "CVE-2026-0002"], closed.CveIds);
        Assert.Equal(["CVE-2026-0001"], closed.ExploitedCveIds);
        Assert.Single(Scan(6, feed, null, App("2.0")).ClosedHoles);
    }

    [Fact]
    public void AHoleTheListTakesBack_IsNotCalledFixed()
    {
        Scan(0, Feed("CVE-2026-0001", "CVE-2026-0002"), null, App("1.0"));

        var closed = Assert.Single(Scan(1, Feed("CVE-2026-0001"), null, App("1.0")).ClosedHoles);

        Assert.Equal(HoleOutcome.ListCorrected, closed.Outcome);
        Assert.Equal(["CVE-2026-0002"], closed.CveIds);
    }

    [Fact]
    public void ARemovedApp_ClosesItsHoles()
    {
        Scan(0, Feed("CVE-2026-0001"), null, App("1.0"));

        var closed = Assert.Single(Scan(1, Feed("CVE-2026-0001")).ClosedHoles);

        Assert.Equal(HoleOutcome.AppRemoved, closed.Outcome);
        Assert.Empty(closed.ToVersion);
    }

    [Theory]
    [InlineData("software.manager.WinGet")]
    [InlineData("software.windows-list")]
    public void NothingIsClosed_WhenAnAppListCouldNotBeRead(string failedCheck)
    {
        var feed = Feed("CVE-2026-0001");
        var broken = new ScanCoverage { Checks = [new CheckRecord { Id = failedCheck, Outcome = CheckOutcome.CouldNotCheck }] };
        Scan(0, feed, null, App("1.0"));

        Assert.Empty(Scan(1, feed, broken).ClosedHoles);
        Assert.Empty(Scan(2, feed, broken, App("2.0")).ClosedHoles);
        Assert.Single(Scan(3, feed, null, App("2.0")).ClosedHoles);
    }

    [Fact]
    public void NothingIsClosed_WhenASecondCopyCouldNotBeCompared()
    {
        var feed = Feed("CVE-2026-0001");
        Scan(0, feed, null, App("1.0"));

        Assert.Empty(Scan(1, feed, null, App("2.0"), App("Unknown", "Archiver (second copy)")).ClosedHoles);
        Assert.Single(Scan(2, feed, null, App("2.0")).ClosedHoles);
    }

    [Fact]
    public void NothingIsClosed_WhenTheAppCouldNotBeCompared()
    {
        var feed = Feed("CVE-2026-0001");
        Scan(0, feed, null, App("1.0"));

        Assert.Empty(Scan(1, feed, null, App("Unknown")).ClosedHoles);

        feed.Products.RemoveAt(0);
        Assert.Empty(Scan(2, feed, null, App("1.0")).ClosedHoles);

        var noList = new SecurityPosture();
        _db.RecordHoles(noList, new ScanCoverage(), Day1.AddDays(3));
        Assert.Empty(noList.ClosedHoles);
    }

    [Fact]
    public void AHoleStaysOpen_WhileAnyCopyStillHasIt()
    {
        var feed = Feed("CVE-2026-0001");
        Scan(0, feed, null, App("1.0"));

        Assert.Empty(Scan(1, feed, null, App("2.0"), App("1.0", id: null)).ClosedHoles);
        Assert.Equal(HoleOutcome.VersionChanged, Assert.Single(Scan(2, feed, null, App("2.0")).ClosedHoles).Outcome);
    }

    [Fact]
    public void AHoleThatComesBack_IsOpenAgainAndKeepsItsEarlierRecord()
    {
        var feed = Feed("CVE-2026-0001");
        Scan(0, feed, null, App("1.0"));
        Scan(1, feed, null, App("2.0"));

        var again = Scan(2, feed, null, App("1.0"));

        Assert.Equal(Day1.AddDays(2), Assert.Single(again.AdvisoryMatches).FoundUtc);
        Assert.Single(again.ClosedHoles);
        Assert.Equal(2, Scan(3, feed, null, App("2.0")).ClosedHoles.Count);
    }

    [Fact]
    public void WindowsPatches_AreFollowedToo()
    {
        SecurityPosture ScanWindows(int day, string build)
        {
            var feed = Feed("CVE-2026-0001");
            var posture = new SecurityPosture { HoleCoverage = HoleMatcher.Evaluate(new SoftwareInventory(), feed).Coverage };
            var windows = WindowsPatchChecker.Check(new OsInfo { Platform = "Windows", Build = build }, new UpdateSummary(), feed);
            posture.HoleCoverage.AddWindows(windows, feed);
            if (windows.Match is not null) posture.AdvisoryMatches.Add(windows.Match);
            _db.RecordHoles(posture, new ScanCoverage(), Day1.AddDays(day));
            return posture;
        }

        Assert.Empty(ScanWindows(0, "26100.100").ClosedHoles);
        Assert.Equal(HoleOutcome.AppRemoved, Assert.Single(ScanWindows(1, "26300.200").ClosedHoles).Outcome);

        var closed = ScanWindows(2, "26300.300").ClosedHoles;
        Assert.Equal(2, closed.Count);
        Assert.Equal((HoleOutcome.VersionChanged, "10.0.26300.200", "10.0.26300.300"), (closed[0].Outcome, closed[0].FromVersion, closed[0].ToVersion));
    }

    [Fact]
    public void RecordsOlderThanAYear_AreDropped()
    {
        var feed = Feed("CVE-2026-0001");
        Scan(0, feed, null, App("1.0"));
        Assert.Single(Scan(1, feed, null, App("2.0")).ClosedHoles);

        Assert.Empty(Scan(400, feed, null, App("2.0")).ClosedHoles);
    }
}
