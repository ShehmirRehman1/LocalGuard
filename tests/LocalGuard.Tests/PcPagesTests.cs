using System.Text;
using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under This PC. Nothing real is repaired or installed.</summary>
public sealed class PcPagesTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    internal static DeviceScanSnapshot Scan(string dir)
    {
        var now = DateTimeOffset.UtcNow;
        var scan = StoragePagesTests.Scan(dir);
        scan.OsInfo = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Version = "25H2", Build = "26200", Architecture = "x64", LifecycleNote = "Microsoft still repairs this version.", Uptime = TimeSpan.FromDays(3) };
        scan.SoftwareInventory.Applications = [App("Git", "WinGet"), App("Paint tool", "WinGet")];
        var pc = scan.HardwareInfo;
        (pc.Manufacturer, pc.Model, pc.CpuName, pc.LogicalCores) = ("Example", "Tower 1", "Example CPU", 16);
        (pc.TotalMemoryGb, pc.AvailableMemoryGb, pc.MemoryUtilizationPercent, pc.CpuUtilizationPercent) = (32, 18, 44, 7);
        pc.Battery = new BatteryHealthInfo { IsPresent = true, ChargePercent = 80, DesignCapacityMwh = 50000, FullChargeCapacityMwh = 44000, Status = "Charging" };
        pc.Disks.Add(new DiskHealthInfo { Name = "Example SSD", MediaType = "SSD", BusType = "NVMe", TotalSizeGb = 931, HealthStatusText = "Healthy", Status = HealthStatus.Healthy, WearPercent = 4, TemperatureCelsius = 41, PowerOnHours = 5120, SparePercent = 97, WriteErrorsUncorrected = 0, HealthReadUtc = now });
        pc.Disks.Add(new DiskHealthInfo { Name = "Example USB", HealthStatusText = "Unknown", Status = HealthStatus.Unknown });
        pc.Gpus = [new GpuInfo { Name = "Example Graphics", DriverVersion = "1.2.3", VramGb = 8 }];
        pc.NetworkAdapters = [new NetworkAdapterInfo { Name = "Ethernet", Type = "Ethernet", Status = "Up", SpeedMbps = 1000, IpAddresses = "192.0.2.10", MacAddress = "00-00-5E-00-53-01" }];
        pc.RamModules = [new RamModuleInfo { Slot = "DIMM 1", CapacityGb = 16, SpeedMhz = 6000, Manufacturer = "Example" }];
        pc.Drivers = [new DriverInfo { DeviceName = "Old printer", Version = "1.0", Provider = "Example", AgeYears = 6, IsSigned = true }, new DriverInfo { DeviceName = "Unsigned pad", Version = "0.1", IsSigned = false }, new DriverInfo { DeviceName = "Sound", Version = "10.0", Provider = "Microsoft", IsSigned = true }];
        pc.RecentCrashes = [new ReliabilityEvent { ProductName = "Paint tool", Source = "Application Error", Summary = "It stopped working.", TimestampUtc = now.AddHours(-3) }];
        pc.UnexpectedShutdownEvents = [new ReliabilityEvent { Source = "Kernel-Power", Summary = "The PC restarted without shutting down.", TimestampUtc = now.AddDays(-9) }];
        scan.Diagnostics.MissingPathDirectories = [@"C:\Gone"];
        scan.Diagnostics.CommandShadows = [new CommandShadow { Command = "python", WinningPath = @"C:\A\python.exe", ShadowedPaths = [@"C:\B\python.exe"] }];
        scan.RecoveryInfo = new RecoveryInfo { SystemRestoreEnabled = true, SystemRestoreSummary = "System Restore is on.", RestorePoints = [new RestorePointInfo { SequenceNumber = 1, Description = "Older", CreationTimeUtc = now.AddDays(-30) }, new RestorePointInfo { SequenceNumber = 2, Description = "Newer", CreationTimeUtc = now.AddDays(-1) }] };
        return scan;
    }

    internal static ScanCoverage Unread(string check) => new() { Checks = [new CheckRecord { Id = check, Title = "Example", Outcome = CheckOutcome.CouldNotCheck, Reason = "Windows did not answer." }] };

    private static InstalledApplication App(string name, string source) => new() { Name = name, PackageId = $"Example.{name.Replace(" ", string.Empty, StringComparison.Ordinal)}", Source = source, Version = "1.0" };

    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = new PageStage();
        List<Page> pages = [.. PageCrawler.Crawl(stage.PcPages, "pc").Values];
        Fill(stage);
        pages.AddRange(PageCrawler.Crawl(stage.PcPages, "pc").Values);
        stage.Agrees = true;
        await stage.PathFolders.CleanAsync();
        pages.Add(stage.At("pc/path"));
        return pages;
    }).GetAwaiter().GetResult();

    private static void Fill(PageStage stage)
    {
        stage.UserPath.Value = $@"{stage.Dir};{stage.Dir}\gone";
        stage.Db.SaveDriverBackupRecord(new DriverBackupRecord { Id = "drivers-1", BackupPath = stage.Dir, DriverCount = 12, CreatedUtc = DateTimeOffset.UtcNow });
        stage.Show(Scan(stage.Dir));
        stage.Lists.Save();
        stage.Lists.Import(ListOf(("WinGet", "Example.Quill"), ("npm", "tool"), ("WinGet", "Example.Git")), "old-pc.json");
    }

    private static string ListOf(params (string Source, string Id)[] apps)
    {
        var scan = new DeviceScanSnapshot { OsInfo = new OsInfo { Platform = "Windows" }, SoftwareInventory = new SoftwareInventory { Applications = [.. apps.Select(a => new InstalledApplication { Name = a.Id, PackageId = a.Id, Source = a.Source, Version = "2.0" })] } };
        return Core.Manifests.WorkstationManifestService.SerializeManifest(Core.Manifests.WorkstationManifestService.CreateFromSnapshot(scan));
    }

    [Fact]
    public void EveryPageThatThisPcLinksTo_IsThere()
    {
        Fill(_stage);
        var pages = PageCrawler.Crawl(_stage.PcPages, "pc");

        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.ThisPc).Tabs, tab => Assert.Contains($"pc/{tab.Key}", pages.Keys));
        Assert.True(pages.Count > 20, string.Join(", ", pages.Keys));
    }

    [Fact]
    public void WindowsFiles_AreNeverCalledFine_BeforeTheyWereChecked()
    {
        _stage.Show(Scan(_stage.Dir));
        Assert.Equal("Not checked yet", _stage.At("pc").Row(TabNames.WindowsFiles)!.Value);
        Assert.Equal("Not checked yet.", _stage.At("pc/windows").Lead);
    }

    [Fact]
    public void TheLastRun_IsReadFromTheRecord_AlsoAfterManyOtherActions()
    {
        _stage.Db.AppendAudit(new AuditRecord { Source = "BrokerClient", Action = nameof(BrokerActionId.SfcScanNow), Result = "Succeeded", Details = "Windows found and repaired 1 damaged system file: example.dll.\nVerification 100% complete." });
        _stage.Db.AppendAudit(new AuditRecord { Source = "BrokerClient", Action = nameof(BrokerActionId.SfcScanNow), Result = "Failed (-1)", Details = BrokerClient.PermissionRefused });
        for (var i = 0; i < 30; i++) _stage.Db.AppendAudit(new AuditRecord { Source = "Test", Action = $"Other{i}", Result = "Succeeded" });
        _stage.Show(Scan(_stage.Dir));

        var page = _stage.At("pc/tool/SfcScanNow");
        Assert.Equal(Tone.Good, page.Row("Windows found and repaired 1 damaged system file: example.dll.")!.Tone);
        Assert.NotNull(page.Row("Verification 100% complete."));
        Assert.Equal("Checked today", _stage.At("pc").Row(TabNames.WindowsFiles)!.Value);
    }

    [Theory]
    [InlineData("It worked.", "", "It worked.")]
    [InlineData("It worked.", "Line of Windows", "It worked.\nLine of Windows")]
    [InlineData("It worked.", "It worked.", "It worked.")]
    [InlineData("", "Line of Windows", "Line of Windows")]
    public void TheRecord_BeginsWithWhatItMeans(string summary, string output, string expected) => Assert.Equal(expected, BrokerClient.DescribeForRecord(summary, output));

    [Fact]
    public async Task EveryTool_StartsItsOwnAction()
    {
        _stage.Show(Scan(_stage.Dir));
        foreach (var row in _stage.At("pc/windows").Groups.SelectMany(g => g.Visible)) await row.Button!.Command.ExecuteAsync(null);

        Assert.Equal(["SfcVerifyOnly", "DismCheckHealth", "DismScanHealth", "SfcScanNow", "DismRestoreHealth", "OptimizeSystemDrive"], _stage.Did);
    }

    [Fact]
    public void ADriveThatWasNotRead_IsNotCalledGood()
    {
        _stage.Show(Scan(_stage.Dir));

        Assert.Equal("Not fully known", _stage.At("pc").Row(TabNames.Drives)!.Value);
        Assert.Equal("Not read", _stage.At("pc/drive/Example USB").Row("Used up")!.Value);
        Assert.Equal("Not read", _stage.At("pc/drive/Example USB").Row("Errors when writing")!.Value);

        var read = _stage.At("pc/drive/Example SSD");
        Assert.Equal(["4%", "97%", "Not reported", "0"], new[] { "Used up", "Spare room left", "Errors when reading", "Errors when writing" }.Select(f => read.Row(f)!.Value));
    }

    [Fact]
    public void Drivers_CanBeSearched_AndTheOddOnesComeFirst()
    {
        _stage.Show(Scan(_stage.Dir));
        var page = _stage.At("pc/drivers");
        Assert.Equal(["Not signed", "Older than 3 years, not from Microsoft", "All others"], page.Groups.Select(g => g.Heading));

        page.Search!.Text = "print";
        Assert.Equal("Old printer", Assert.Single(_stage.At("pc/drivers").Groups.SelectMany(g => g.Visible)).Title);
        page.Search.Text = "nothing like this";
        Assert.Equal("No driver has this name.", Assert.Single(_stage.At("pc/drivers").Groups.SelectMany(g => g.Visible)).Title);
    }

    [Fact]
    public void Drivers_AreGroupedByWhatTheyAreFor()
    {
        var scan = new DeviceScanSnapshot();
        DriverInfo Of(string name, string? kind) => new() { DeviceName = name, Version = "1.0", IsSigned = true, DeviceClass = kind };
        scan.HardwareInfo.Drivers = [Of("Card", "DISPLAY"), Of("Cable", "NET"), Of("Radio", "Net"), Of("Speaker", "MEDIA"), Of("Odd", "SOMETHING"), Of("Old scan", null)];
        _stage.Show(scan);
        var kinds = _stage.At("pc/drivers").Groups.Single();

        Assert.Equal(["Graphics 1 driver", "Network 2 drivers", "Other 2 drivers", "Sound 1 driver"], kinds.Visible.Cast<Row>().Select(r => $"{r.Title} {r.Value}"));
        var network = _stage.Open("pc/drivers", "Network");
        Assert.Equal((Opening.Here, "Cable,Radio"), (network.Opening, string.Join(",", network.Groups[0].Visible.Select(r => r.Title))));
    }

    [WindowsFact]
    public async Task Path_CanBeCleaned_AndPutBack()
    {
        Fill(_stage);
        var before = _stage.UserPath.Value;
        _stage.Agrees = true;

        await _stage.At("pc/path").Button(ButtonNames.CleanPath)!.Command.ExecuteAsync(null);
        Assert.Equal(_stage.Dir, _stage.UserPath.Value);
        Assert.Null(_stage.At("pc/path").Button(ButtonNames.CleanPath));

        await _stage.At("pc/path").Button(ButtonNames.RestorePath)!.Command.ExecuteAsync(null);
        Assert.Equal(before, _stage.UserPath.Value);
    }

    [Fact]
    public async Task AList_ShowsWhatIsMissing_AndSaysWhyAnInstallFailed()
    {
        Fill(_stage);
        var id = _stage.Lists.Lists.Single(l => l.Name == "old-pc.json").Id;
        var page = _stage.At($"pc/list/{id}");
        Assert.Equal("2 apps missing here", page.Title);
        Assert.Equal("2.0 in the list, 1.0 here", page.Row("Git")!.Value);
        Assert.Equal("1.0", page.Row("Paint tool")!.Value);

        _stage.Agrees = true;
        await page.Button(ButtonNames.InstallAllOfList)!.Command.ExecuteAsync(null);
        Assert.Contains(_stage.At($"pc/list/{id}").Groups[0].Visible, r => r.Title.StartsWith("tool: ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AList_IsOnlyDeletedAfterYes()
    {
        Fill(_stage);
        var id = _stage.Lists.Lists[0].Id;

        await _stage.Lists.DeleteAsync(id);
        Assert.Contains(_stage.Lists.Lists, l => l.Id == id);
        Assert.True(_stage.Asked!.IsDestructive);

        _stage.Agrees = true;
        await _stage.Lists.DeleteAsync(id);
        Assert.Equal("The list is gone", _stage.At($"pc/list/{id}").Title);
    }

    [Fact]
    public async Task AList_CanBeSavedAndOpenedAsAFile()
    {
        Fill(_stage);
        await _stage.Lists.SaveAsFileAsync();
        var saved = Encoding.UTF8.GetString(_stage.Saved!);
        Assert.Contains("Example.Git", saved, StringComparison.Ordinal);

        _stage.FileToOpen = new ChosenFile("mine.json", "not a list");
        await _stage.Lists.OpenFileAsync();
        Assert.Equal("mine.json is not a list of apps from LocalGuard.", _stage.Did[^1]);
    }

    [Fact]
    public void NoBattery_AndAnUnreadOne_AreDifferent()
    {
        var scan = Scan(_stage.Dir);
        scan.HardwareInfo.Battery = null;
        _stage.Show(scan);
        Assert.Null(_stage.At("pc").Row(TabNames.Battery));
        Assert.Equal(string.Empty, _stage.At("pc/battery").Lead);

        scan.Coverage = Unread("hardware.battery");
        _stage.Show(scan);
        Assert.StartsWith("This could not be checked.", _stage.At("pc/battery").Lead, StringComparison.Ordinal);
    }
}
