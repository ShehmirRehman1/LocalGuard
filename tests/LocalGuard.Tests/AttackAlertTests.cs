using LocalGuard.Core.Advisories;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>A background check stays silent unless attackers use a hole on this PC, and it says so once.</summary>
public sealed class AttackAlertTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-alerts-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;
    private readonly List<(string Title, string Body)> _sent = [];
    private bool _canSend = true;
    private HoleCoverage? _coverage = new();
    private ScanCoverage _scan = new();

    public AttackAlertTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { /* temp folder, best effort */ }
    }

    private Task<bool> Alert(params VulnerabilityAdvisoryMatch[] matches) =>
        new AttackAlertSender(_db, (title, body) =>
        {
            if (_canSend) _sent.Add((title, body));
            return Task.FromResult(_canSend);
        }).AlertAsync(new DeviceScanSnapshot { Coverage = _scan, SecurityPosture = new SecurityPosture { HoleCoverage = _coverage, AdvisoryMatches = [.. matches] } });

    private static VulnerabilityAdvisoryMatch Match(string app, params string[] exploited) => new()
    {
        ProductName = app, InstalledVersion = "1.0", Severity = FindingSeverity.Critical, CveIds = ["CVE-2026-0999", .. exploited], ExploitedCveIds = [.. exploited],
        Remediation = "The update to 2.0 closes all of them."
    };

    [Fact]
    public async Task AHoleNobodyAttacks_IsNotAnAlert()
    {
        Assert.False(await Alert(Match("Archiver")));
        Assert.Empty(_sent);
    }

    [Fact]
    public async Task AnAttackedHole_IsToldOnce_WithWhatToDo()
    {
        Assert.True(await Alert(Match("Archiver", "CVE-2026-0001")));
        Assert.False(await Alert(Match("Archiver", "CVE-2026-0001")));

        var (title, body) = Assert.Single(_sent);
        Assert.Contains("Archiver", title, StringComparison.Ordinal);
        Assert.Contains("The update to 2.0 closes all of them.", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OnlyWhatIsNew_IsTold()
    {
        await Alert(Match("Archiver", "CVE-2026-0001"));
        await Alert(Match("Archiver", "CVE-2026-0001"), Match("Browser", "CVE-2026-0002"), Match("Player", "CVE-2026-0003"));

        Assert.Equal(2, _sent.Count);
        Assert.DoesNotContain("Archiver", _sent[1].Title + _sent[1].Body, StringComparison.Ordinal);
        Assert.Contains("Browser, Player", _sent[1].Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AHoleThatComesBack_IsToldAgain()
    {
        await Alert(Match("Archiver", "CVE-2026-0001"));
        await Alert();
        await Alert(Match("Archiver", "CVE-2026-0001"));

        Assert.Equal(2, _sent.Count);
    }

    [Fact]
    public async Task ACheckWithoutTheList_ForgetsNothing()
    {
        await Alert(Match("Archiver", "CVE-2026-0001"));
        _coverage = null;
        await Alert();
        _coverage = new HoleCoverage();
        await Alert(Match("Archiver", "CVE-2026-0001"));

        Assert.Single(_sent);
    }

    [Fact]
    public async Task AnAppListThatCouldNotBeRead_ForgetsNothing()
    {
        await Alert(Match("Archiver", "CVE-2026-0001"));
        _scan = new ScanCoverage { Checks = [new CheckRecord { Id = "software.windows-list", Outcome = CheckOutcome.CouldNotCheck }] };
        await Alert();
        _scan = new ScanCoverage();
        await Alert(Match("Archiver", "CVE-2026-0001"));

        Assert.Single(_sent);
    }

    [Fact]
    public async Task AVersionThatCouldNotBeRead_IsNotForgotten()
    {
        await Check("1.0");
        await Check("Unknown");
        await Check("1.0");

        Assert.Single(_sent);

        Task<bool> Check(string version)
        {
            var feed = new HoleFeed
            {
                Products =
                [
                    new HoleProduct
                    {
                        Id = "archiver", Name = "Archiver", PackageIds = ["Acme.Archiver"],
                        Holes = [new HoleRange { Before = "2.0", Ids = ["CVE-2026-0001"], Exploited = ["CVE-2026-0001"], Severity = FindingSeverity.High }]
                    }
                ]
            };
            var app = new InstalledApplication { Name = "Archiver", PackageId = "Acme.Archiver", Version = version, Source = "WinGet" };
            var result = HoleMatcher.Evaluate(new SoftwareInventory { Applications = [app] }, feed);
            _coverage = result.Coverage;
            return Alert([.. result.Matches]);
        }
    }

    [Fact]
    public async Task AnAlertThatCouldNotBeShown_IsTriedAgain()
    {
        _canSend = false;
        Assert.False(await Alert(Match("Archiver", "CVE-2026-0001")));
        _canSend = true;
        Assert.True(await Alert(Match("Archiver", "CVE-2026-0001")));
        Assert.Single(_sent);
    }
}
