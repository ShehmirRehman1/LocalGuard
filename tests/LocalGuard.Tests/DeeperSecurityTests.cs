using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.FeedBuilder;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Missing Windows patches, drivers attackers abuse, and how likely an attack is.</summary>
public sealed class DeeperSecurityTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 6, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true };
    private const string BadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static HoleFeed Feed() => new()
    {
        GeneratedUtc = Now,
        Products =
        [
            new HoleProduct
            {
                Id = "windows-11-26h2", Name = "Windows 11 26H2", OsBuild = 26300,
                Holes =
                [
                    new HoleRange { Before = "10.0.26300.200", Ids = ["CVE-2026-1", "CVE-2026-2"], Severity = FindingSeverity.High, Likelihood = new() { ["CVE-2026-1"] = 0.12 } },
                    new HoleRange { Before = "10.0.26300.300", Ids = ["CVE-2026-3"], Exploited = ["CVE-2026-3"], Severity = FindingSeverity.High, Likelihood = new() { ["CVE-2026-3"] = 0.94 } }
                ]
            }
        ],
        AbusedDrivers = [new AbusedDriver { Name = "badio.sys", Hashes = [AbusedDriver.ShortHash(BadHash)] }]
    };

    private static OsInfo Windows(string build) => new() { Platform = "Windows", Edition = "Windows 11 Pro", Version = "26H2", Build = build };

    private static UpdateSummary Pending(params string[] titles) => new()
    {
        OnlineChecksPerformed = true,
        PendingUpdates = [.. titles.Select((t, i) => new PendingUpdateItem { Name = t, Id = $"id{i}", Source = "WindowsUpdate" })]
    };

    [Fact]
    public void WindowsBehindOnPatches_IsReportedWithItsHoles()
    {
        var result = WindowsPatchChecker.Check(Windows("26300.150"), new UpdateSummary(), Feed());

        Assert.Equal(WindowsPatchState.PatchesMissing, result.State);
        Assert.Equal(["CVE-2026-3", "CVE-2026-1", "CVE-2026-2"], result.Match!.CveIds);
        Assert.Equal(FindingSeverity.Critical, result.Match.Severity);
        Assert.Equal("10.0.26300.300", result.Match.FixedInVersion);
        Assert.Contains("3 known security holes", result.Match.Summary, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("26300.300", WindowsPatchState.UpToDate)]
    [InlineData("26300.200", WindowsPatchState.PatchesMissing)]
    [InlineData("26200.9000", WindowsPatchState.NotInList)]
    [InlineData("26300", WindowsPatchState.NotInList)]
    [InlineData("", WindowsPatchState.NotInList)]
    public void WindowsState_IsOnlyUpToDateWhenItWasReallyCompared(string build, WindowsPatchState expected) =>
        Assert.Equal(expected, WindowsPatchChecker.Check(Windows(build), new UpdateSummary(), Feed()).State);

    [Theory]
    [InlineData("2026-12 Security Update (KB5099999) (26300.300)", HoleFixState.UpdateClosesIt)]
    [InlineData("2026-11 Security Update (KB5088888) (26300.200)", HoleFixState.UpdateIsNotEnough)]
    [InlineData("2026-12 Cumulative Update for Windows 11 (KB5099999)", HoleFixState.UpdateMayCloseIt)]
    [InlineData("2026-12 .NET Update (KB5077777) (26200.300)", HoleFixState.UpdateMayCloseIt)]
    public void PendingWindowsUpdate_IsCheckedToo(string title, HoleFixState expected) =>
        Assert.Equal(expected, WindowsPatchChecker.Check(Windows("26300.150"), Pending(title), Feed()).Match!.FixState);

    [Fact]
    public void NoPendingWindowsUpdate_SaysSo_AndPendingRestartComesFirst()
    {
        Assert.Equal(HoleFixState.NoUpdateFound, WindowsPatchChecker.Check(Windows("26300.150"), Pending(), Feed()).Match!.FixState);

        var os = Windows("26300.150");
        os.PendingReboot = true;
        Assert.StartsWith("Restart", WindowsPatchChecker.Check(os, Pending(), Feed()).Match!.Remediation, StringComparison.Ordinal);
    }

    [Fact]
    public void AbusedDriver_IsFoundByContentNotByName()
    {
        var renamed = new KernelDriverFile { Path = @"C:\Tools\harmless.sys", ShortHash = AbusedDriver.ShortHash(BadHash.ToUpperInvariant()), IsRunning = true };
        var sameName = new KernelDriverFile { Path = @"C:\Windows\System32\drivers\badio.sys", ShortHash = new string('f', AbusedDriver.ShortHashLength) };

        var match = Assert.Single(AbusedDriverChecker.Check([renamed, sameName], Feed()));

        Assert.Equal("harmless.sys", match.ProductName);
        Assert.Equal(FindingSeverity.High, match.Severity);
        Assert.Contains("running now", match.Summary, StringComparison.Ordinal);
        Assert.Contains(renamed.Path, match.Summary, StringComparison.Ordinal);
        Assert.DoesNotContain('\\', match.InstalledVersion); // reports do not scrub this field
        Assert.Contains("do not delete", match.Remediation, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KnownMalwareDriver_IsCritical()
    {
        var feed = Feed();
        feed.AbusedDrivers[0].IsMalware = true;
        var match = Assert.Single(AbusedDriverChecker.Check([new KernelDriverFile { Path = "x.sys", ShortHash = AbusedDriver.ShortHash(BadHash) }], feed));
        Assert.Equal(FindingSeverity.Critical, match.Severity);
        Assert.Contains("malware", match.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0.94, "94% chance of attack in the next 30 days")]
    [InlineData(0.004, "Under 1% chance of attack in the next 30 days")]
    [InlineData(null, "")]
    public void AttackChance_IsShownInPlainWords(double? likelihood, string expected) =>
        Assert.Equal(expected, new VulnerabilityAdvisoryMatch { AttackLikelihood = likelihood }.AttackChanceText);

    [Fact]
    public void AttackChance_CountsOnlyOpenHoles_AndIsNotAGuessWhenAttacksAreKnown()
    {
        var open = WindowsPatchChecker.Check(Windows("26300.150"), new UpdateSummary(), Feed()).Match!;
        Assert.Equal(0.94, open.AttackLikelihood);
        Assert.Equal("Attacks are already happening", open.AttackChanceText);

        var feed = Feed();
        feed.Products[0].Holes[1].Exploited.Clear();
        feed.Products[0].Holes.Add(new HoleRange { Before = "10.0.26300.100", Ids = ["CVE-2026-1"] });
        Assert.Equal(0.94, WindowsPatchChecker.Check(Windows("26300.150"), new UpdateSummary(), feed).Match!.AttackLikelihood);
        feed.Products[0].Holes[1].Likelihood.Clear();
        Assert.Equal(0, WindowsPatchChecker.Check(Windows("26300.150"), new UpdateSummary(), feed).Match!.AttackLikelihood);
    }

    [Fact]
    public void ScanFindings_IncludeMissingPatchesAndAbusedDrivers()
    {
        var snapshot = new DeviceScanSnapshot { OsInfo = Windows("26300.150") };
        snapshot.SecurityPosture.AdvisoryMatches.Add(WindowsPatchChecker.Check(snapshot.OsInfo, new UpdateSummary(), Feed()).Match!);
        var (_, findings) = DiagnosticRuleEngine.Evaluate(snapshot);
        Assert.Contains(findings, f => f.Category == "Security Advisory" && f.Title.Contains("Windows 11 26H2", StringComparison.Ordinal));
    }

    private static NvdCve WindowsCve(string id, string product, string before) => JsonSerializer.Deserialize<NvdCve>(
        $$$"""{"id":"{{{id}}}","vulnStatus":"Analyzed","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:{{{product}}}:*:*:*:*:*:*:x64:*","versionEndExcluding":"{{{before}}}"}]}]}]}""", Options)!;

    [Fact]
    public void Builder_KeepsOnlyRangesOfTheRightWindowsBuild()
    {
        var factory = new HoleFeedFactory([new ProductSource { Id = "w", Name = "Windows", Cpes = ["microsoft:windows_11_26h2"], MakerNames = ["Microsoft/Windows 11 Version 26H2"], OsBuild = 26300 }]);
        factory.Add(WindowsCve("CVE-2026-1", "windows_11_26h2", "10.0.26300.200"));
        factory.Add(WindowsCve("CVE-2026-2", "windows_11_26h2", "10.0.26200.900"));
        using var record = JsonDocument.Parse("""{"containers":{"cna":{"affected":[{"vendor":"Microsoft","product":"Windows 11 Version 26H2","platforms":["x64-based Systems"],"versions":[{"version":"10.0.26300.0","lessThan":"10.0.26300.300","status":"affected"}]}]}}}""");
        factory.AddMakerRecord(new NvdCve { Id = "CVE-2026-3" }, record.RootElement);

        var product = factory.Build(new HashSet<string>(), new Dictionary<string, double> { ["CVE-2026-1"] = 0.5, ["CVE-2026-3"] = 0.002 }, Now).Products.Single();

        Assert.Equal(26300, product.OsBuild);
        Assert.Equal(["10.0.26300.200", "10.0.26300.300"], product.Holes.Select(h => h.Before));
        Assert.Equal(0.5, product.Holes[0].Likelihood["CVE-2026-1"]);
        Assert.Empty(product.Holes[1].Likelihood); // under 1% is left out to keep the file small
    }

    [Fact]
    public void Builder_ReadsAbusedDrivers_AndRefusesASuspiciouslyShortList()
    {
        var drivers = AbusedDriverReader.Read(
        [
            new LolDriver { Category = "vulnerable driver", Verified = "TRUE", Tags = ["badio.sys"], KnownVulnerableSamples = [new() { Sha256 = BadHash }, new() { Sha256 = BadHash }, new() { Sha256 = "" }] },
            new LolDriver { Category = "malicious", Verified = "True", Tags = ["evil.sys"], KnownVulnerableSamples = [new() { Sha256 = new string('a', 64) }] },
            new LolDriver { Category = "malicious", Verified = "FALSE", Tags = ["maybe.sys"], KnownVulnerableSamples = [new() { Sha256 = new string('b', 64) }] }
        ]);

        Assert.Equal(["badio.sys", "evil.sys"], drivers.Select(d => d.Name));
        Assert.Equal([AbusedDriver.ShortHash(BadHash)], drivers[0].Hashes);
        Assert.True(drivers[1].IsMalware);

        var factory = new HoleFeedFactory([]);
        var feed = new HoleFeed { GeneratedUtc = Now, AbusedDrivers = drivers };
        Assert.Contains(factory.FindProblems(feed, Now, 1500, 300_000), p => p.Contains("driver", StringComparison.OrdinalIgnoreCase));
    }
}
