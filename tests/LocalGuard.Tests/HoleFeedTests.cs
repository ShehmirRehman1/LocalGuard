using System.Net;
using System.Security.Cryptography;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

public sealed class HoleFeedTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-holes-{Guid.NewGuid():N}");
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private byte[] Spki => _key.ExportSubjectPublicKeyInfo();

    public HoleFeedTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        _key.Dispose();
        try { Directory.Delete(_dir, true); } catch (IOException) { /* temp folder, best effort */ }
    }

    private static HoleFeed Feed(DateTimeOffset? generated = null) => new()
    {
        GeneratedUtc = generated ?? new DateTimeOffset(2026, 12, 20, 6, 0, 0, TimeSpan.Zero),
        Products =
        [
            new HoleProduct
            {
                Id = "7zip", Name = "7-Zip", CanonicalIds = ["7zip"], PackageIds = ["7zip.7zip"], NamePrefixes = ["7-Zip"],
                Holes =
                [
                    new HoleRange { Before = "25.00", Ids = ["CVE-2025-0001", "CVE-2025-0002"], Severity = FindingSeverity.High },
                    new HoleRange { Before = "25.01", Ids = ["CVE-2025-0003"], Exploited = ["CVE-2025-0003"], Severity = FindingSeverity.Medium }
                ]
            },
            new HoleProduct
            {
                Id = "nodejs", Name = "Node.js", CanonicalIds = ["nodejs"], PackageIds = ["OpenJS.NodeJS"], NamePrefixes = ["Node.js"],
                Holes =
                [
                    new HoleRange { From = "20.0.0", Before = "20.19.4", Ids = ["CVE-2025-0010"], Severity = FindingSeverity.High },
                    new HoleRange { From = "22.0.0", Before = "22.17.1", Ids = ["CVE-2025-0010"], Severity = FindingSeverity.High }
                ]
            },
            new HoleProduct
            {
                Id = "firefox", Name = "Firefox", CanonicalIds = ["firefox"], PackageIds = ["Mozilla.Firefox"], NamePrefixes = ["Mozilla Firefox"], ExcludedNameWords = ["ESR"],
                Holes = [new HoleRange { Before = "146.0", Ids = ["CVE-2025-0020"], Severity = FindingSeverity.High }]
            },
            new HoleProduct
            {
                Id = "firefox-esr", Name = "Firefox ESR", PackageIds = ["Mozilla.Firefox.ESR"], NamePrefixes = ["Mozilla Firefox"], RequiredNameWords = ["ESR"],
                Holes = [new HoleRange { Before = "140.6.0", Ids = ["CVE-2025-0020"], Severity = FindingSeverity.High }]
            },
            new HoleProduct
            {
                Id = "python", Name = "Python", CanonicalIds = ["python"], PackageIds = ["Python.Python.3.14"], NamePrefixes = ["Python 3"], VersionScheme = HoleVersionSchemes.PythonInstaller,
                Holes = [new HoleRange { From = "3.14.0", Before = "3.14.2", Ids = ["CVE-2025-0030"], Severity = FindingSeverity.Medium }]
            },
            new HoleProduct
            {
                Id = "vlc", Name = "VLC", CanonicalIds = ["vlc"], PackageIds = ["VideoLAN.VLC"], NamePrefixes = ["VLC media player"],
                Holes =
                [
                    new HoleRange { Exactly = "3.0.20", Ids = ["CVE-2024-0040"], Severity = FindingSeverity.High },
                    new HoleRange { Through = "3.0.18", Ids = ["CVE-2023-0041"], Severity = FindingSeverity.Low }
                ]
            },
            new HoleProduct { Id = "spotify", Name = "Spotify", PackageIds = ["Spotify.Spotify"], NamePrefixes = ["Spotify"] }
        ]
    };

    private static InstalledApplication App(string name, string version, string? id = null, string source = "WinGet", string? canonical = null) =>
        new() { Name = name, Version = version, PackageId = id, Source = source, CanonicalId = canonical };

    private static HoleEvaluation Evaluate(params InstalledApplication[] apps) =>
        HoleMatcher.Evaluate(new SoftwareInventory { Applications = [.. apps] }, Feed());

    // ---- signed file ----

    [Fact]
    public void SignedFile_RoundTrips()
    {
        var bytes = HoleFeedEnvelope.Pack(Feed(), _key);

        Assert.True(HoleFeedEnvelope.TryOpen(bytes, Spki, out var feed, out _));
        Assert.Equal(7, feed!.Products.Count);
        Assert.Equal("25.01", feed.Products[0].Holes[1].Before);
    }

    [Fact]
    public void SignedFile_RejectsEveryKindOfTampering()
    {
        var good = HoleFeedEnvelope.Pack(Feed(), _key);
        foreach (var position in new[] { 0, HoleFeedEnvelope.HeaderLength - 1, HoleFeedEnvelope.HeaderLength, good.Length - 1 })
        {
            var bad = (byte[])good.Clone();
            bad[position] ^= 0x01;
            Assert.False(HoleFeedEnvelope.TryOpen(bad, Spki, out var feed, out var reason));
            Assert.Null(feed);
            Assert.NotEmpty(reason);
        }

        Assert.False(HoleFeedEnvelope.TryOpen(good[..40], Spki, out _, out _));
        Assert.False(HoleFeedEnvelope.TryOpen([], Spki, out _, out _));
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.False(HoleFeedEnvelope.TryOpen(good, otherKey.ExportSubjectPublicKeyInfo(), out _, out _));
    }

    // ---- matching ----

    [Theory]
    [InlineData("24.09", 3, "25.01")]
    [InlineData("25.00", 1, "25.01")]
    [InlineData("25.01", 0, null)]
    [InlineData("26.00", 0, null)]
    public void OpenHoles_AreCountedAgainstTheExactFixedVersion(string installed, int holes, string? fixedIn)
    {
        var match = Evaluate(App("7-Zip", installed, "7zip.7zip")).Matches.SingleOrDefault();

        Assert.Equal(holes, match?.CveIds.Count ?? 0);
        Assert.Equal(fixedIn, match?.FixedInVersion);
    }

    [Fact]
    public void HoleUsedByAttackers_LeadsAndRaisesSeverity()
    {
        var match = Assert.Single(Evaluate(App("7-Zip", "24.09", "7zip.7zip")).Matches);

        Assert.Equal("CVE-2025-0003", match.AdvisoryId);
        Assert.Equal(FindingSeverity.Critical, match.Severity);
        Assert.Equal(["CVE-2025-0003"], match.ExploitedCveIds);
        Assert.Contains("attackers", match.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("20.19.3", "20.19.4")]
    [InlineData("20.19.4", null)]
    [InlineData("22.17.0", "22.17.1")]
    [InlineData("24.1.0", null)]
    public void EachReleaseBranch_IsJudgedByItsOwnFix(string installed, string? fixedIn)
    {
        var match = Evaluate(App("Node.js", installed, "OpenJS.NodeJS")).Matches.SingleOrDefault();
        Assert.Equal(fixedIn, match?.FixedInVersion);
    }

    [Fact]
    public void FirefoxEsr_IsNotJudgedByTheNormalFirefoxVersion()
    {
        Assert.Empty(Evaluate(App("Mozilla Firefox ESR (x64 en-US)", "140.6.0", source: "WindowsRegistry", canonical: "firefox")).Matches);
        Assert.Single(Evaluate(App("Mozilla Firefox ESR (x64 en-US)", "140.5.0", source: "WindowsRegistry", canonical: "firefox")).Matches);
        Assert.Single(Evaluate(App("Mozilla Firefox (x64 en-US)", "145.0", source: "WindowsRegistry", canonical: "firefox")).Matches);
    }

    [Theory]
    [InlineData("3.14.1150.0", 1)]
    [InlineData("3.14.2150.0", 0)]
    [InlineData("3.14.11150.0", 0)]
    [InlineData("3.14.1", 1)]
    public void PythonInstallerVersions_AreReadCorrectly(string installed, int matches) =>
        Assert.Equal(matches, Evaluate(App("Python 3.14 (64-bit)", installed, source: "WindowsRegistry")).Matches.Count);

    [Fact]
    public void ExactAndLastAffectedVersions_AreMatchedWithoutInventingAFix()
    {
        Assert.Null(Assert.Single(Evaluate(App("VLC media player", "3.0.20", "VideoLAN.VLC")).Matches).FixedInVersion);
        Assert.Single(Evaluate(App("VLC media player", "3.0.18", "VideoLAN.VLC")).Matches);
        Assert.Empty(Evaluate(App("VLC media player", "3.0.19", "VideoLAN.VLC")).Matches);
        Assert.Empty(Evaluate(App("VLC media player", "3.0.21", "VideoLAN.VLC")).Matches);
    }

    [Theory]
    [InlineData("Python", "VSCode")]
    [InlineData("Node.js", "npm")]
    public void DeveloperPackagesSharingAnAppsName_AreIgnored(string name, string source)
    {
        var result = Evaluate(App(name, "1.0.0", source: source, canonical: "python"));
        Assert.Empty(result.Matches);
        Assert.Equal(0, result.Coverage.AppsTotal);
    }

    [Fact]
    public void AppsWithoutRecords_AreReportedAsUnknownNeverAsSafe()
    {
        var coverage = Evaluate(
            App("7-Zip", "26.00", "7zip.7zip"),
            App("Spotify", "1.2.70", "Spotify.Spotify"),
            App("Some Printer Tool", "2.1", source: "WindowsRegistry"),
            App("VLC media player", "Unknown", "VideoLAN.VLC")).Coverage;

        Assert.Equal(4, coverage.AppsTotal);
        Assert.Equal(1, coverage.AppsChecked);
        Assert.Equal(["Some Printer Tool", "Spotify"], coverage.AppsWithoutData.Order(StringComparer.Ordinal));
        Assert.Equal(["VLC media player"], coverage.AppsWithUnreadableVersion);
    }

    private static HoleEvaluation EvaluateOne(string installed, string? scheme, params HoleRange[] holes)
    {
        foreach (var hole in holes.Where(h => h.Ids.Count == 0)) hole.Ids = ["CVE-2026-0100"];
        var feed = new HoleFeed { Products = [new HoleProduct { Id = "app", Name = "App", PackageIds = ["Acme.App"], VersionScheme = scheme, Holes = [.. holes] }] };
        return HoleMatcher.Evaluate(new SoftwareInventory { Applications = [App("Acme App", installed, "Acme.App")] }, feed);
    }

    [Theory]
    [InlineData("14.0.9", "2024.4", 0)]
    [InlineData("2024.2", "2024.4", 1)]
    [InlineData("1.43.6", "2020-06-15", 0)]
    [InlineData("14.0.9", "14.1", 1)]
    public void YearVersions_AreNotComparedWithNormalVersions(string installed, string fixedIn, int matches) =>
        Assert.Equal(matches, EvaluateOne(installed, null, new HoleRange { Before = fixedIn }).Matches.Count);

    [Theory]
    [InlineData("7.3.55624", "7.2.5", 0, 0)]
    [InlineData("7.3.55624", "7.4.0", 1, 0)]
    [InlineData("7.3.55624", "7.3.5", 0, 1)]
    [InlineData("7.3.6.55624", "7.3.5", 0, 0)]
    public void ZoomVersionsThatDropAPart_AreUnknownOnlyWhenThatPartMatters(string installed, string fixedIn, int matches, int unreadable)
    {
        var result = EvaluateOne(installed, HoleVersionSchemes.ZoomInstaller, new HoleRange { Before = fixedIn });

        Assert.Equal(matches, result.Matches.Count);
        Assert.Equal(unreadable, result.Coverage.AppsWithUnreadableVersion.Count);
        Assert.Equal(1 - unreadable, result.Coverage.AppsChecked);
    }

    [Theory]
    [InlineData("1.1.1k", 1)]
    [InlineData("1.1.1w", 0)]
    [InlineData("1.1.1za", 0)]
    [InlineData("3.0.0", 0)]
    public void OpenSslLetterVersions_AreOrdered(string installed, int matches) =>
        Assert.Equal(matches, EvaluateOne(installed, HoleVersionSchemes.LetterSuffix, new HoleRange { From = "1.1.1", Before = "1.1.1w" }).Matches.Count);

    [Fact]
    public void OldChocolateyRecord_DoesNotOverruleWhatWindowsSaysIsInstalled()
    {
        var stale = App("python314", "3.14.1", "python314", "Chocolatey");
        var feed = Feed();
        feed.Products.Single(p => p.Id == "python").PackageIds.Add("python314");

        Assert.Single(HoleMatcher.Evaluate(new SoftwareInventory { Applications = [stale] }, feed).Matches);
        var both = HoleMatcher.Evaluate(new SoftwareInventory { Applications = [stale, App("Python 3.14.2", "3.14.2", "Python.Python.3.14")] }, feed);
        Assert.Empty(both.Matches);
        Assert.Equal(1, both.Coverage.AppsTotal);
    }

    [Theory]
    [InlineData("chocolatey-core.extension", "Chocolatey")]
    [InlineData("KB2919355", "Chocolatey")]
    [InlineData("Microsoft.VCLibs.Desktop.14", "WinGet")]
    [InlineData("Microsoft.WindowsAppRuntime.1.8", "WinGet")]
    public void SupportComponents_AreNotCountedAsApps(string id, string source) =>
        Assert.Equal(0, Evaluate(App(id, "1.0", id, source)).Coverage.AppsTotal);

    [Fact]
    public void AppsListedOnlyByPackageId_GetAReadableName() =>
        Assert.Equal("7-Zip", Assert.Single(Evaluate(App("7zip.7zip", "24.00", "7zip.7zip")).Matches).ProductName);

    [Fact]
    public void SameAppListedTwice_IsReportedOnce() =>
        Assert.Single(Evaluate(App("7-Zip", "24.09", "7zip.7zip"), App("7-Zip 24.09 (x64)", "24.09", source: "WindowsRegistry")).Matches);

    // ---- does an update close it? ----

    [Theory]
    [InlineData("25.01", HoleFixState.UpdateClosesIt)]
    [InlineData("25.00", HoleFixState.UpdateIsNotEnough)]
    [InlineData(null, HoleFixState.NoUpdateFound)]
    public void PendingUpdate_IsComparedWithTheVersionThatClosesTheHole(string? offered, HoleFixState expected)
    {
        var matches = Evaluate(App("7-Zip", "24.09", "7zip.7zip")).Matches;
        var updates = new UpdateSummary { OnlineChecksPerformed = true };
        if (offered is not null)
            updates.PendingUpdates.Add(new PendingUpdateItem { Id = "7zip.7zip", Name = "7-Zip", Source = "WinGet", AvailableVersion = offered });

        HoleFixAnnotator.Annotate(matches, updates, Feed());

        Assert.Equal(expected, Assert.Single(matches).FixState);
    }

    [Theory]
    [InlineData("25.01", "25.01", "The update to 25.01 closes all of them. It needs a fresh install: uninstall the app first, then install it again.")]
    [InlineData("25.00", "25.01", "Update to 25.00 anyway. 1 known hole is still open in that version. A fresh install of 25.01 closes all of them.")]
    [InlineData("25.01", "26.00", "The update to 25.01 closes all of them.")]
    public void AdviceNamesTheFreshInstall_WhenItIsNeededToCloseTheHole(string offered, string byFreshInstall, string advice)
    {
        var matches = Evaluate(App("7-Zip", "24.09", "7zip.7zip")).Matches;
        HoleFixAnnotator.Annotate(matches, new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Id = "7zip.7zip", Name = "7-Zip", AvailableVersion = offered, FreshInstallVersion = byFreshInstall }] }, Feed());
        Assert.Equal(advice, Assert.Single(matches).Remediation);
    }

    [Theory]
    [InlineData("3.0.21", HoleFixState.UpdateClosesIt)]
    [InlineData("3.0.20", HoleFixState.UpdateIsNotEnough)]
    [InlineData("unknown", HoleFixState.UpdateMayCloseIt)]
    public void PendingUpdate_IsCheckedAgainstTheListItself_WhenNoFixedVersionWasPublished(string offered, HoleFixState expected)
    {
        var matches = Evaluate(App("VLC media player", "3.0.18", "VideoLAN.VLC")).Matches;
        var updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Id = "VideoLAN.VLC", Name = "VLC media player", AvailableVersion = offered }] };

        HoleFixAnnotator.Annotate(matches, updates, Feed());

        Assert.Equal(expected, Assert.Single(matches).FixState);
    }

    [Theory]
    [InlineData("7.6.10", 1)]
    [InlineData("7.6.11.0", 0)]
    [InlineData("7.7.0", 1)]
    [InlineData("7.5.9", 1)]
    [InlineData("7.7.1", 0)]
    public void FixInsideTheInstalledReleaseLine_BeatsAWiderCatchAllRange(string installed, int matches) =>
        Assert.Equal(matches, EvaluateOne(installed, null, new HoleRange { From = "7.6.0", Before = "7.6.11" }, new HoleRange { From = "1.0.0", Before = "7.7.1" }).Matches.Count);

    [Fact]
    public void FixedVersion_IsTheLowestOneThatReallyClosesEveryHole()
    {
        var match = Assert.Single(EvaluateOne("3.14.1", null,
            new HoleRange { Before = "3.14.12" }, new HoleRange { Before = "3.15.0" }, new HoleRange { From = "3.15.0", Before = "3.15.4" }, new HoleRange { From = "3.16.0", Before = "3.16.2" }).Matches);

        Assert.Equal("3.14.12", match.FixedInVersion);

        var feed = new HoleFeed { Products = [new HoleProduct { Id = "app", Name = "App", PackageIds = ["Acme.App"], Holes =
        [
            new HoleRange { Before = "3.14.12", Ids = ["CVE-2026-0101"] },
            new HoleRange { From = "3.15.0", Before = "3.15.4", Ids = ["CVE-2026-0101"] },
            new HoleRange { Before = "3.15.0", Ids = ["CVE-2026-0102"] }
        ] }] };
        Assert.Equal("3.15.4", Assert.Single(HoleMatcher.Evaluate(new SoftwareInventory { Applications = [App("Acme App", "3.14.1", "Acme.App")] }, feed).Matches).FixedInVersion);
    }

    [Fact]
    public void FixedVersion_IsShownTheWayTheMakerWritesIt() =>
        Assert.Equal("1.1.1za", Assert.Single(EvaluateOne("1.1.1k", HoleVersionSchemes.LetterSuffix, new HoleRange { Before = "1.1.1za" }, new HoleRange { Before = "1.1.1w", Ids = ["CVE-2026-0101"] }).Matches).FixedInVersion);

    [Fact]
    public void FixedVersion_IsStillNamed_WhenItIsNewerThanEveryVagueRecord()
    {
        Assert.Equal("5.0", Assert.Single(EvaluateOne("3.0", null, new HoleRange { Before = "5.0" }, new HoleRange { Through = "4.9", Ids = ["CVE-2026-0101"] }).Matches).FixedInVersion);
        Assert.Null(Assert.Single(EvaluateOne("3.0", null, new HoleRange { Before = "5.0" }, new HoleRange { Through = "5.0", Ids = ["CVE-2026-0101"] }).Matches).FixedInVersion);
    }

    [Fact]
    public void WithoutAnOnlineCheck_FixStateStaysUnknown()
    {
        var matches = Evaluate(App("7-Zip", "24.09", "7zip.7zip")).Matches;
        HoleFixAnnotator.Annotate(matches, new UpdateSummary(), Feed());
        Assert.Equal(HoleFixState.NotChecked, Assert.Single(matches).FixState);
    }

    // ---- download and storage ----

    private sealed class BytesHandler(byte[] body, HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new ByteArrayContent(body) });
    }

    private async Task<(bool Succeeded, string Message)> Download(HoleFeedStore store, byte[] body, HttpStatusCode status = HttpStatusCode.OK)
    {
        using var handler = new BytesHandler(body, status);
        using var client = new HttpClient(handler);
        return await store.RefreshAsync(client);
    }

    [Fact]
    public async Task Download_KeepsTheGoodListWhenTheNewOneIsBadOrOlder()
    {
        var newest = new DateTimeOffset(2026, 12, 21, 6, 0, 0, TimeSpan.Zero);
        var store = new HoleFeedStore(_dir, publicKeySpki: Spki);
        Assert.Null(store.Current);
        Assert.DoesNotContain("previous list", (await Download(store, [], HttpStatusCode.NotFound)).Message, StringComparison.Ordinal); // there is none
        Assert.DoesNotContain("previous list", (await Download(store, [1, 2, 3])).Message, StringComparison.Ordinal);

        Assert.True((await Download(store, HoleFeedEnvelope.Pack(Feed(newest), _key))).Succeeded);
        Assert.Contains("The previous list was kept.", (await Download(store, [], HttpStatusCode.NotFound)).Message, StringComparison.Ordinal);

        Assert.False((await Download(store, HoleFeedEnvelope.Pack(Feed(newest.AddDays(-1)), _key))).Succeeded);
        Assert.False((await Download(store, [1, 2, 3])).Succeeded);
        Assert.False((await Download(store, [], HttpStatusCode.NotFound)).Succeeded);

        Assert.Equal(newest, store.Current!.GeneratedUtc);
        Assert.Equal(newest, new HoleFeedStore(_dir, publicKeySpki: Spki).Current!.GeneratedUtc);
    }

    [Fact]
    public async Task ListChangedOnDisk_IsNotTrusted()
    {
        var store = new HoleFeedStore(_dir, publicKeySpki: Spki);
        await Download(store, HoleFeedEnvelope.Pack(Feed(), _key));
        var bytes = await File.ReadAllBytesAsync(store.FilePath, TestContext.Current.CancellationToken);
        bytes[^1] ^= 0x01;
        await File.WriteAllBytesAsync(store.FilePath, bytes, TestContext.Current.CancellationToken);

        Assert.Null(new HoleFeedStore(_dir, publicKeySpki: Spki).Current);
    }

    // ---- inside the app ----

    [Fact]
    public async Task AdvisoryService_UsesOnlyTheSignedList()
    {
        var store = new HoleFeedStore(_dir, publicKeySpki: Spki);
        await Download(store, HoleFeedEnvelope.Pack(Feed(), _key));
        var service = new LocalAdvisoryService(_dir, feedStore: store);
        var inventory = new SoftwareInventory { Applications = [App("7-Zip", "26.00", "7zip.7zip", canonical: "7zip"), App("Mozilla Firefox", "137.0.1", "Mozilla.Firefox", canonical: "firefox")] };
        var posture = new SecurityPosture();

        service.ApplyTo(posture, inventory, new OsInfo { LifecycleStatus = OsLifecycleStatus.Supported }, new UpdateSummary());

        var match = Assert.Single(posture.AdvisoryMatches);
        Assert.Equal("Mozilla Firefox", match.ProductName);
        Assert.Equal(2, posture.HoleCoverage!.AppsChecked);
        Assert.Equal(store.Current!.GeneratedUtc, posture.HoleCoverage.ListGeneratedUtc);
    }

    [Fact]
    public async Task SecurityPage_SaysWhatWasNotChecked()
    {
        var db = new LocalGuard.Core.Storage.LocalGuardDb(Path.Combine(_dir, "test.db"));
        db.Initialize();
        var store = new HoleFeedStore(_dir, publicKeySpki: Spki);
        var service = new LocalAdvisoryService(_dir, feedStore: store);
        var page = new LocalGuard.App.ViewModels.SecurityViewModel(service, db, (_, _, _, _) => Task.FromResult(true), () => true, () => { }, _ => { }, () => { });
        var snapshot = new DeviceScanSnapshot { SoftwareInventory = new SoftwareInventory { Applications = [App("7-Zip", "26.00", "7zip.7zip"), App("Spotify", "1.2", "Spotify.Spotify")] } };

        service.ApplyTo(snapshot.SecurityPosture, snapshot.SoftwareInventory, snapshot.OsInfo, snapshot.Updates);
        page.UpdateFromSnapshot(snapshot);
        Assert.Contains("not checked yet", page.AdvisoryCatalogText, StringComparison.Ordinal);
        Assert.False(page.IsAdvisoryResultReliable);

        await Download(store, HoleFeedEnvelope.Pack(Feed(DateTimeOffset.UtcNow.AddHours(-1)), _key));
        service.ApplyTo(snapshot.SecurityPosture, snapshot.SoftwareInventory, snapshot.OsInfo, snapshot.Updates);
        page.UpdateFromSnapshot(snapshot);

        Assert.StartsWith("1 of 2 apps checked", page.AdvisoryCatalogText, StringComparison.Ordinal);
        Assert.Equal("No known holes in the 1 app that could be checked", page.AdvisoriesEmptyTitle);
        Assert.True(page.IsAdvisoryResultReliable);
        Assert.True(page.HasUncheckedApps);
        Assert.Contains("Spotify", page.UncheckedAppsText, StringComparison.Ordinal);
    }

    [Fact]
    public void OldList_IsNeverShownAsAllClear()
    {
        var db = new LocalGuard.Core.Storage.LocalGuardDb(Path.Combine(_dir, "test.db"));
        var page = new LocalGuard.App.ViewModels.SecurityViewModel(new LocalAdvisoryService(_dir), db, (_, _, _, _) => Task.FromResult(true), () => true, () => { }, _ => { }, () => { });
        var snapshot = new DeviceScanSnapshot();
        snapshot.SecurityPosture.HoleCoverage = new HoleCoverage { AppsTotal = 3, AppsChecked = 3, ListGeneratedUtc = DateTimeOffset.UtcNow.AddDays(-8) };

        page.UpdateFromSnapshot(snapshot);

        Assert.False(page.IsAdvisoryResultReliable);
        Assert.Contains("over a week old", page.AdvisoryCatalogText, StringComparison.Ordinal);
    }

    [Fact]
    public void DatabaseIsKept_WhenTheAppStartsAgain()
    {
        var path = Path.Combine(_dir, "kept.db");
        new LocalGuard.Core.Storage.LocalGuardDb(path).SetSetting("a", "b");

        var secondStart = new LocalGuard.Core.Storage.LocalGuardDb(path);

        Assert.Equal("b", secondStart.GetSetting("a"));
        Assert.Null(secondStart.LastRecoveryWarning);
    }

    [Fact]
    public void DatabaseWithAnotherLayout_IsDeletedAndStartedAgain()
    {
        var path = Path.Combine(_dir, "app.db");
        using (var conn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "CREATE TABLE app_settings (key TEXT, value TEXT); PRAGMA user_version = 3;";
            cmd.ExecuteNonQuery();
        }

        var db = new LocalGuard.Core.Storage.LocalGuardDb(path);
        db.SetSetting("a", "b");

        Assert.Equal("b", db.GetSetting("a"));
        Assert.Contains("older layout", db.LastRecoveryWarning, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(_dir, "*.bak"));
    }
}
