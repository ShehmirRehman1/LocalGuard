using LocalGuard.App.Pages;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the second pass over every page showed.</summary>
public sealed class SecondRunFindingsTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static PlanItemDisposition PlanFor313(params InstalledApplication[] others)
    {
        var scan = new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory { Applications = [new InstalledApplication { Name = "Python", PackageId = "Python.Python.3.14", Source = "WinGet", Version = "3.14.11", CanonicalId = "python" }, new InstalledApplication { Name = "python313", PackageId = "python313", Source = "Chocolatey", Version = "3.13.14", CanonicalId = "python" }, .. others] },
            Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Name = "python313", Id = "python313", Source = "Chocolatey", CurrentVersion = "3.13.14", AvailableVersion = "3.13.17" }] }
        };
        return UpdatePlanner.BuildPlan(scan, new UpdateChoices()).Items.Single().Disposition;
    }

    /// <summary>Python 3.13 and 3.14 are two programs. Holding the update of one back because of the other leaves its holes open.</summary>
    [Fact]
    public void APythonNextToAnother_GetsItsOwnUpdates()
    {
        Assert.Equal(PlanItemDisposition.WillUpdate, PlanFor313(new InstalledApplication { Name = "Python 3.13.14 (64-bit)", Source = "WindowsRegistry", Version = "3.13.14150.0", CanonicalId = "python" }));
        Assert.Equal(PlanItemDisposition.SkippedOverlap, PlanFor313()); // only Chocolatey still remembers it, so an update would install it again
    }

    [Fact]
    public void ACheckWithAProblem_LeadsToIt()
    {
        var scan = new DeviceScanSnapshot
        {
            Findings = [new DiagnosticFinding { RuleId = "hardware.reliability.crashes", Severity = FindingSeverity.Medium, Title = "Crashes", PlainSummary = "One program stopped." }],
            Coverage = new ScanCoverage { Checks = [new CheckRecord { Id = "hardware.crashes", Title = "Program crashes", Area = "Hardware", Outcome = CheckOutcome.Problem, Problems = 1 }] }
        };
        var id = Assert.Single(ScanCheckCatalog.All, c => c.Rules.Contains("hardware.reliability.crashes", StringComparer.Ordinal)).Id;
        scan.Coverage.Checks[0].Id = id;
        _stage.Show(scan);

        Assert.Equal("home/hardware.reliability.crashes", Assert.Single(_stage.At($"activity/check/{id}").Groups.Single(g => g.Heading == "Problems").Visible).Path);
    }

    [Fact]
    public void WhatIsUpToDate_DoesNotStandUnderCanWait()
    {
        _stage.Show(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Name = "Tool", Id = "Example.Tool", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "1.1" }] } });
        var waiting = _stage.At("updates").Groups.Single(g => g.Heading == "Can wait");

        Assert.Equal(["WinGet"], waiting.Visible.Select(r => r.Title));
        Assert.Equal("Up to date", _stage.At("updates").Row(TabNames.Windows)!.Value);
    }

    [Theory]
    [InlineData("activity/updates")]
    [InlineData("security/closed")]
    public void APageWithNothingToList_SaysSoInItsTitle(string path)
    {
        _stage.Show(new DeviceScanSnapshot());
        var page = _stage.At(path);
        Assert.Equal(PageKind.One, page.Kind);
        Assert.Empty(page.Groups);
    }

    [Fact]
    public void ACleanWindows_IsNotAskedToInstallAgain()
    {
        _stage.Show(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true } });
        Assert.Equal("Up to date", _stage.At("updates/windows").Row("All Windows updates")!.Value);
        Assert.Null(_stage.At("updates/windows").Row("All Windows updates")!.Button);

        _stage.Show(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true, FailedChecks = ["Windows Update"] } });
        Assert.Equal("No answer", _stage.At("updates").Row(TabNames.Windows)!.Value);
        Assert.Equal("No answer", _stage.At("updates/windows").Lead);
        Assert.NotNull(_stage.At("updates/windows").Row("All Windows updates")!.Button);

        _stage.Show(new DeviceScanSnapshot());
        Assert.NotNull(_stage.At("updates/windows").Row("All Windows updates")!.Button); // nobody asked Windows yet
    }
}
