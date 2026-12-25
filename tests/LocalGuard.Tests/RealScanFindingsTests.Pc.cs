using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

// Apps, storage and this PC
public sealed partial class RealScanFindingsTests
{
    private static Dictionary<string, string> Facts(Page page) => page.Groups.SelectMany(g => g.Visible).OfType<Row>().DistinctBy(r => r.Title).ToDictionary(r => r.Title, r => r.Value, StringComparer.Ordinal);

    private void ShowPc(HardwareInfo hardware)
    {
        var scan = Scan();
        scan.HardwareInfo = hardware;
        _stage.Show(scan);
    }

    [Theory]
    [InlineData("2.1.356 (Example Tool)", "2.1.356")]
    [InlineData("example version is 0.40.25", "0.40.25")]
    [InlineData("example v2.6.6-beta.1", "2.6.6-beta.1")]
    [InlineData("Detected", "Detected")]
    public void AToolsAnswer_IsReducedToItsVersion(string answer, string version) => Assert.Equal(version, AiWorkspaceAdapter.VersionIn(answer));

    [Fact]
    public void AProgramThatCrashedOften_IsOneRow()
    {
        ReliabilityEvent At(int hours, string source) => new() { ProductName = "tool.exe", Source = source, TimestampUtc = DateTimeOffset.UtcNow.AddHours(-hours), Summary = "The program tool.exe version 1.0 stopped interacting with Windows." };
        ShowPc(new HardwareInfo { RecentCrashes = [At(1, "Application Hang"), At(2, "Application Error"), At(3, "Application Hang")], UnexpectedShutdownEvents = [new ReliabilityEvent { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-3), Summary = "The PC started again without having shut down properly." }] });
        var page = _stage.At("pc/crashes");
        var row = Assert.Single(In(page, "Apps, last 7 days"));

        Assert.Equal("tool.exe", row.Title);
        Assert.StartsWith("3 times, ", row.Value, StringComparison.Ordinal);
        Assert.Equal(["Stopped answering", "Crashed", "Stopped answering"], In(_stage.At(row.Path!), "Last 7 days").Select(r => r.Value));
        Assert.Equal("Turned off without shutting down", Assert.Single(In(page, "Shutdowns nobody asked for, last 30 days")).Title);

        ShowPc(new HardwareInfo { RecentCrashes = [At(1, "Application Error"), At(2, "Application Error")] });
        var page2 = _stage.At(Assert.Single(In(_stage.At("pc/crashes"), "Apps, last 7 days")).Path!);
        Assert.All(In(page2, "Crashed, last 7 days"), r => Assert.Empty(r.Value)); // the heading says it once
    }

    [Fact]
    public void AGraphicsCard_ShowsOnlyWhatIsKnown_AndPlainDates()
    {
        ShowPc(new HardwareInfo { Gpus = [new GpuInfo { Name = "Card", DriverVersion = "32.0", DriverDate = "2026-12-09" }] });
        var facts = Facts(_stage.At("pc/graphics/Card"));

        Assert.DoesNotContain("Unknown", facts.Values);
        Assert.Equal("Dec 9, 2026", facts["Driver from"]);
    }

    [Fact]
    public void AnAddress_ThatOnlyWindowsUses_IsNotShownAsTheAddress()
    {
        ShowPc(new HardwareInfo { NetworkAdapters = [new NetworkAdapterInfo { Name = "Ethernet", Status = "Up", IpAddresses = "fe80::1:2%20, 192.0.2.7" }, new NetworkAdapterInfo { Name = "Wi-Fi", Status = "Down", IpAddresses = "fe80::1:3%21" }] });

        Assert.Equal("192.0.2.7", Facts(_stage.At("pc/network/Ethernet"))["Address"]);
        var off = _stage.At("pc/network/Wi-Fi");
        Assert.Equal("Not connected.", off.Lead);
        Assert.DoesNotContain("Address", Facts(off).Keys);
    }

    [Fact]
    public void AFullRecycleBin_CanBeEmptiedFromTheFirstPage()
    {
        var scan = Scan();
        scan.Diagnostics.RecycleBin = new RecycleBinContents(36_000, 150);
        _stage.Show(scan);
        Assert.Equal(ButtonNames.EmptyRecycleBin, _stage.At("storage").Row(TabNames.RecycleBin)!.Button!.Text);
    }

    [Fact]
    public void TheLinuxOfDocker_HasNothingToUpdate()
    {
        var scan = Scan();
        scan.SoftwareInventory.WslDistros = [new WslDistroInfo { Name = "Ubuntu", State = "Stopped", Version = "2" }, new WslDistroInfo { Name = "docker-desktop", State = "Running", Version = "2" }];
        _stage.Show(scan);
        var page = _stage.At("apps/dev");
        Assert.NotNull(page.Row("Ubuntu")!.Button);
        Assert.Null(page.Row("docker-desktop")!.Button);
    }

    [Fact]
    public void RestorePoints_SayOnce_ThatOnlyAnAdministratorSeesThem()
    {
        var scan = Scan();
        scan.RecoveryInfo.SystemRestoreSummary = "Windows shows restore points only to an administrator, so it is unknown whether any exist.";
        _stage.Show(scan);
        Assert.Single(_stage.At("pc/restore").Groups.SelectMany(g => g.Visible), r => r.Title.Contains("administrator", StringComparison.Ordinal));
    }
}
