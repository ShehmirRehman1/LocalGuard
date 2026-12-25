using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Core.Logging;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What looking at the pages with the scan of a real, full PC showed.</summary>
public sealed partial class RealScanFindingsTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static IEnumerable<Row> In(Page page, string heading) => page.Groups.Single(g => g.Heading == heading).Visible;

    private static DeviceScanSnapshot Scan(SecurityPosture? security = null, UpdateSummary? updates = null, params InstalledApplication[] apps) => new()
    {
        SecurityPosture = security ?? new SecurityPosture(), Updates = updates ?? new UpdateSummary { OnlineChecksPerformed = true }, SoftwareInventory = new SoftwareInventory { Applications = [.. apps] }
    };

    [Fact]
    public void AHoleWithoutAnUpdate_IsNotCalledAnUpdate()
    {
        var hole = new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = "Papyrus", InstalledVersion = "1.0", FixedInVersion = "1.4", Confidence = AdvisoryConfidence.High, CveIds = ["CVE-2026-1"], Summary = "It has vulnerabilities." };
        var item = Assert.Single(TodoList.Build(Scan(new SecurityPosture { AdvisoryMatches = [hole] }), null).Items, i => i.About == ScreenNames.Security);

        Assert.Equal("Papyrus has 1 known vulnerability", item.Title);
        Assert.StartsWith("Get version 1.4 or newer", item.Steps[0], StringComparison.Ordinal);
    }

    [Fact]
    public void AButtonThatLeadsThere_LeavesOutTheClicksToGetThere()
    {
        List<string> did = [];
        var home = HomePagesTests.Make(did);
        home.Show(new DeviceScanSnapshot { Findings = [new DiagnosticFinding { RuleId = "hardware.reliability.crashes", Severity = FindingSeverity.Medium, Title = "Crashes", PlainSummary = "One program stopped." }] }, null);
        var page = home.Build("home/hardware.reliability.crashes")!;

        Assert.StartsWith("Open ", Assert.Single(page.Buttons).Text, StringComparison.Ordinal);
        Assert.StartsWith("Update the program that crashes", Assert.Single(In(page, "What to do")).Title, StringComparison.Ordinal);
    }

    [Fact]
    public void AppsNobodyWatches_LeadToTheirPages_AndHaveNoRule()
    {
        _stage.Show(Scan(null, new UpdateSummary { OnlineChecksPerformed = true, Uncovered = [new UncoveredApp { Name = "Scanner 1.0", Version = "1.0" }] },
            new InstalledApplication { Name = "Scanner 1.0", PackageId = "scan", Version = "1.0", Source = "WindowsRegistry" }));
        var row = Assert.IsType<Row>(Assert.Single(In(_stage.At("apps/alone"), "Not watched")));
        Assert.Equal(("Scanner", "1.0", "apps/app/WindowsRegistry:scan"), (row.Title, row.Value, row.Path));

        var app = _stage.At(row.Path!);
        Assert.Contains(app.Groups.SelectMany(g => g.Visible).OfType<Row>(), r => r is { Title: "Updates", Value: "Not watched" });
        Assert.DoesNotContain(app.Groups.SelectMany(g => g.Visible), r => r is ChoiceRow);
    }

    [Fact]
    public void AProgramWithManyPorts_IsOneRow()
    {
        NetworkListenerEntry At(int port, string address, bool outside = true) => new() { ProcessName = "server.exe", ProcessId = 7, Port = port, Protocol = "TCP", LocalAddress = address, IsExposedExternally = outside };
        _stage.Show(Scan(new SecurityPosture { NetworkListeners = [At(80, "0.0.0.0"), At(80, "::"), At(81, "0.0.0.0"), At(82, "0.0.0.0"), At(83, "0.0.0.0"), At(90, "127.0.0.1", false)] }));
        var row = Assert.IsType<Row>(Assert.Single(In(_stage.At("network/programs"), "From your network")));

        Assert.Equal("4 ports", row.Value);
        Assert.Equal(["Port 80", "Port 81", "Port 82", "Port 83"], In(_stage.At(row.Path!), "From your network").OfType<Row>().Select(r => r.Title));
    }

    /// <summary>Every Windows waits for connections with the same few programs of its own, so they must not raise a warning on every PC.</summary>
    [Theory]
    [InlineData("svchost", false)]
    [InlineData("example", true)]
    public void PartsOfWindows_DoNotCountAsProgramsOpenToTheNetwork(string name, bool isTold)
    {
        var scan = Scan(new SecurityPosture { NetworkListeners = [.. Enumerable.Range(0, 20).Select(i => new NetworkListenerEntry { ProcessName = isTold ? $"{name}{i}" : name, ProcessId = i, Port = 5000 + i, Protocol = "TCP", LocalAddress = "0.0.0.0", IsExposedExternally = true })] });
        Assert.Equal(isTold, Core.Rules.DiagnosticRuleEngine.Evaluate(scan).Findings.Exists(f => f.RuleId == "decl.security.exposed-programs"));

        _stage.Show(scan);
        Assert.Equal(!isTold, _stage.At("network/programs").Groups.Any(g => g.Heading == "Parts of Windows"));
    }

    [Fact]
    public void AService_CanBeSwitchedOffInWindows()
    {
        _stage.Show(Scan(new SecurityPosture { ThirdPartyServices = [new ServiceSecurityEntry { ServiceName = "svc", DisplayName = "Example Service", ImagePath = @"C:\Example\svc.exe" }] }));
        _stage.At("security/start/service/svc").Button(ButtonNames.OpenInWindows)!.Command.Execute(null);
        Assert.Contains("windows services.msc", _stage.Did);
    }

    [Fact]
    public void TheNextRunOfATask_IsWrittenLikeEveryOtherTime()
    {
        var time = DateTime.Now.Date.AddDays(1).AddHours(22);
        _stage.Show(Scan(new SecurityPosture { ScheduledTasks = [new ScheduledTaskEntry { TaskName = "Example", Path = @"\Maker\Example", NextRun = time.ToString(System.Globalization.CultureInfo.CurrentCulture), Author = @"PC\somebody" }] }));
        var page = _stage.At(@"security/start/task/\Maker\Example");
        var facts = page.Groups.SelectMany(g => g.Visible).OfType<Row>().ToDictionary(r => r.Title, r => r.Value, StringComparer.Ordinal);

        Assert.StartsWith("Tomorrow, ", facts["Next run"], StringComparison.Ordinal);
        Assert.Equal("somebody", facts["Made by"]);
        Assert.Contains("in the folder Maker", Assert.Single(In(page, "To switch it off")).Title, StringComparison.Ordinal);
    }

    /// <summary>The scan can be hours old, and the program that locked the update can be closed by now.</summary>
    [Fact]
    public async Task AnUpdateOfAnOpenApp_CanBeTriedAgain()
    {
        var isOpen = true;
        var update = new PendingUpdateItem { Id = "tool", Name = "Tool", Source = "nothing", BlockedBy = ["tool"] };
        var service = new MaintenanceExecutionService(new AppTestEnv.StubBrokerClient(), new PackageAdapterRegistry([], NullLocalGuardLogger.Instance), _stage.Db, freeSystemDriveGb: () => 100, isRunning: _ => isOpen);

        Assert.Equal("Deferred", (await service.UpgradeSingleItemAsync(update, ct: TestContext.Current.CancellationToken)).Outcome);
        isOpen = false;
        Assert.NotEqual("Deferred", (await service.UpgradeSingleItemAsync(update, ct: TestContext.Current.CancellationToken)).Outcome);
        Assert.False(update.IsBlockedByRunningProcess);
    }

    [Fact]
    public void TheDatabaseOfATest_IsNeverInTheRealFolder()
    {
        using var env = new AppTestEnv();
        Assert.NotEqual(Core.Storage.LocalGuardDb.GetDefaultDataDirectory(), env.Main.Settings.DataFolder);
        Assert.Equal(_stage.Dir, _stage.Db.Folder);
    }
}
