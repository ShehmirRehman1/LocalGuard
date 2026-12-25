using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>This PC: its health, Windows' own repair tools, and copies to go back to.</summary>
public sealed partial class PcPages : IPageSource
{
    public const string Root = "pc";
    public const string ListPath = "pc/list/";
    private const string Drive = "pc/drive/";
    private const string Crash = "pc/crash/";
    private const string Tool = "pc/tool/";
    private const string Driver = "pc/driver/";
    private const string DriverKind = "pc/drivers/";
    private const string Command = "pc/command/";
    private const string Copy = "pc/copy/";
    private const string Graphics = "pc/graphics/";
    private const string Network = "pc/network/";

    private readonly PcViewModel _pc;
    private readonly PathViewModel _path;
    private readonly AppListsViewModel _lists;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly Func<string, IReadOnlyList<Group>> _problems;
    private readonly SearchField _driverSearch;

    /// <param name="problems">The open problems of a part of the app, as on Home.</param>
    public PcPages(PcViewModel pc, PathViewModel path, AppListsViewModel lists, AppPictures pictures, Shell shell, Func<string, IReadOnlyList<Group>> problems)
    {
        (_pc, _path, _lists, _pictures, _shell, _problems) = (pc, path, lists, pictures, shell, problems);
        _driverSearch = new SearchField("Search drivers", Tell);
        pc.Changed += (_, _) => Tell();
        path.Changed += (_, _) => Tell();
        lists.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "pc/drives" => Drives(),
        "pc/battery" => Battery(),
        "pc/crashes" => Crashes(),
        "pc/windows" => WindowsFiles(),
        "pc/path" => PathPage(),
        "pc/about" => About(),
        "pc/restore" => RestorePoints(),
        "pc/drivers" => Drivers(),
        "pc/lists" => Lists(),
        _ when After(path, Drive) is { } n => PhysicalDrives().Keyed(d => d.Name).PageOf(n, DrivePage),
        _ when After(path, Crash) is { } n => AllCrashes.PageOf(n, CrashPage),
        _ when After(path, Tool) is { } name => ToolPage(name),
        _ when After(path, DriverKind) is { } kind => DriversOfKind(kind),
        _ when After(path, Driver) is { } n => AllDrivers.PageOf(n, DriverPage),
        _ when After(path, Command) is { } n => Diagnostics.CommandShadows.Keyed(c => c.Command).PageOf(n, CommandPage),
        _ when After(path, Copy) is { } id => CopyPage(id),
        _ when After(path, Graphics) is { } n => Hardware.Gpus.Keyed(g => g.Name).PageOf(n, GraphicsPage),
        _ when After(path, Network) is { } n => Adapters.PageOf(n, NetworkPage),
        _ when After(path, ListPath) is { } id => ListPage(id),
        _ => null
    };

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private HardwareInfo Hardware => _pc.Scan?.HardwareInfo ?? new HardwareInfo();

    private List<(string Key, DriverInfo Item)> AllDrivers => Hardware.Drivers.Keyed(d => $"{d.DeviceName}|{d.Provider}");
    private List<(string Key, NetworkAdapterInfo Item)> Adapters => Hardware.NetworkAdapters.Keyed(a => a.Name);

    /// <summary>One page for each app that crashed, and one for each time the PC went off.</summary>
    private List<(string Key, ReliabilityEvent Item)> AllCrashes => Hardware.RecentCrashes.DistinctBy(c => c.ProductName, StringComparer.OrdinalIgnoreCase).Concat(Hardware.UnexpectedShutdownEvents).Keyed(KeyOf);

    private static string KeyOf(ReliabilityEvent crash) => crash.ProductName.Length > 0 ? crash.ProductName : $"{crash.TimestampUtc.UtcTicks}";

    private static string? After(string path, string start) => path.StartsWith(start, StringComparison.Ordinal) ? path[start.Length..] : null;

    private string? WhyUnknown(string fact) => _pc.Scan is null ? "The PC was not scanned yet." : _pc.Scan.Coverage.WhyUnknown(fact);

    private Page Hub()
    {
        if (_pc.Scan is not { } scan) return new Page { Kind = PageKind.Hub, Title = ScreenNames.ThisPc, Lead = "Not looked yet.", Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Scan)), Groups = [new Group(string.Empty, [ListsRow()])] };

        List<Group> groups = [.. _problems(ScreenNames.ThisPc)];
        List<Row> health =
        [
            new Row("drives", TabNames.Drives) { Icon = PageIcon.Drive, Value = DrivesText(), Tone = ToneOfDrives(), Path = "pc/drives" },
            new Row("crashes", TabNames.Crashes) { Icon = PageIcon.Warning, Value = CrashesText(), Path = "pc/crashes" },
            new Row("windows", TabNames.WindowsFiles) { Icon = PageIcon.Repair, Value = LastCheck() is { } run ? run.Succeeded ? $"Checked {PageParts.Ago(run.When).ToLowerInvariant()}" : "Needs a look" : "Not checked yet", Tone = LastCheck() is { Succeeded: false } ? Tone.Wait : Tone.Quiet, Path = "pc/windows" },
            new Row("path", TabNames.PathFolders) { Icon = PageIcon.Path, Value = PathText(), Path = "pc/path" },
            new Row("about", TabNames.AboutThisPc) { Icon = PageIcon.Computer, Path = "pc/about" }
        ];
        if (Hardware.Battery is { IsPresent: true } battery) health.Insert(1, new Row("battery", TabNames.Battery) { Icon = PageIcon.Health, Value = battery.WearPercent is { } wear ? $"{100 - wear:0}%" : "Unknown", Path = "pc/battery" });
        groups.Add(new Group("Health", health));
        groups.Add(new Group("To go back to",
        [
            new Row("restore", TabNames.RestorePoints) { Icon = PageIcon.Restore, Value = Points() is { Count: > 0 } points ? points[0].CreationTimeUtc is { } made ? PageParts.Ago(made) : $"{points.Count}" : WhyUnknown("RecoveryInfo.RestorePoints") is null ? "None" : "Unknown", Path = "pc/restore" },
            new Row("drivers", TabNames.Drivers) { Icon = PageIcon.Chip, Value = _pc.DriverCopies.Count > 0 ? $"Saved {PageParts.Ago(_pc.DriverCopies[0].CreatedUtc).ToLowerInvariant()}" : "No copy yet", Path = "pc/drivers" },
            ListsRow()
        ]));

        var uptime = scan.OsInfo.Uptime is { } on ? $", on for {(on.TotalDays >= 2 ? $"{(int)on.TotalDays} days" : Words.Count(Math.Max(1, (int)on.TotalHours), "hour"))}" : string.Empty;
        return new Page { Kind = PageKind.Hub, Title = ScreenNames.ThisPc, Lead = $"{scan.OsInfo.Edition}{uptime}.", Buttons = _shell.Buttons(), Groups = groups };
    }

    private Row ListsRow() => new("lists", TabNames.SetupLists) { Icon = PageIcon.List, Value = _lists.Lists.Count > 0 ? $"Saved {PageParts.Ago(_lists.Lists[0].CreatedUtc).ToLowerInvariant()}" : "No list yet", Path = "pc/lists" };

    // ---- drives

    private List<DiskHealthInfo> PhysicalDrives() => [.. Hardware.Disks.Where(d => d.IsPhysicalDisk)];

    private string DrivesText() => PhysicalDrives() switch
    {
        [] => "Unknown",
        var all when all.Exists(d => d.HasDriveWarning || d.Status is HealthStatus.Critical or HealthStatus.AttentionRequired) => "Needs a look",
        var all when all.TrueForAll(d => d.Status == HealthStatus.Healthy) => "Good",
        _ => "Not fully known"
    };

    private Tone ToneOfDrives() => PhysicalDrives().Exists(d => d.HasDriveWarning || d.Status == HealthStatus.Critical) ? Tone.Bad : DrivesText() == "Needs a look" ? Tone.Wait : Tone.Quiet;

    private Page Drives()
    {
        List<Group> groups = [];
        groups.AddGroup(string.Empty, PhysicalDrives().Keyed(d => d.Name).Select(d => new Row(d.Key, d.Item.Name) { Icon = PageIcon.Drive, Value = d.Item.HasDriveWarning ? "Reports a problem" : d.Item.HealthStatusText, Tone = d.Item.HasDriveWarning ? Tone.Bad : PageParts.ToneOf(d.Item.Status), Path = Drive + d.Key }));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_pc.Scan, "HardwareInfo.Disks", "No drive was found.")]));
        groups.AddGroup("Free space", StoragePages.VolumesOf(_pc.Scan).Select(StoragePages.VolumeRow));
        groups.AddGroup("Temperature", Hardware.ThermalReadings.Select((t, i) => new Row($"{i}", t.Sensor) { Value = $"{t.Celsius:0} °C" }));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.Drives, Groups = groups,
            Lead = Hardware.PrivilegedProbeTimestampUtc is { } read ? $"Fully read {PageParts.Ago(read).ToLowerInvariant()}." : string.Empty,
            Buttons = _shell.Buttons(new PageButton(ButtonNames.ProbeFirmware, _pc.CheckAsAdministratorAsync, ButtonRole.Second))
        };
    }

    private Page DrivePage(DiskHealthInfo drive)
    {
        var wasRead = drive.HealthReadUtc is not null;
        const string NotRead = "Not read";
        List<Row> facts =
        [
            PageParts.Fact("Size", drive.TotalSizeGb > 0 ? SizeText.OfMb(drive.TotalSizeGb * 1024) : "Unknown"), PageParts.Fact("Kind", string.Join(", ", new[] { drive.MediaType, drive.BusType }.Where(t => t.Length > 0))),
            PageParts.Fact("Used up", drive.WearPercent is { } wear ? $"{wear}%" : NotRead), PageParts.Fact("Temperature", drive.TemperatureCelsius is { } heat ? $"{heat} °C" : NotRead),
            PageParts.Fact("Running for", drive.PowerOnHours is { } hours ? $"{hours:N0} hours" : NotRead),
            PageParts.Fact("Errors when reading", drive.ReadErrorsUncorrected is { } reads ? $"{reads:N0}" : wasRead ? "Not reported" : NotRead), PageParts.Fact("Errors when writing", drive.WriteErrorsUncorrected is { } writes ? $"{writes:N0}" : wasRead ? "Not reported" : NotRead)
        ];
        if (drive.SparePercent is { } spare) facts.Add(PageParts.Fact("Spare room left", $"{spare}%"));
        List<Group> groups = [new Group(string.Empty, facts) { Footer = drive.HealthReadUtc is { } read ? DateTimeOffset.UtcNow - read < TimeSpan.FromDays(1) ? string.Empty : $"Read {PageParts.Ago(read).ToLowerInvariant()}." : string.Empty }];
        groups.Add(Hardware.DriveTrends.Find(t => t.Name == drive.Name) is { } trend
            ? new Group("Over time", [new TextRow("head", trend.Headline) { Tone = PageParts.ToneOf(trend.Status) }]) { Detail = trend.ReadingCount > 1 ? $"Read on {trend.ReadingCount} days since {PageParts.Ago(trend.SinceUtc).ToLowerInvariant()}" : string.Empty }
            : new Group("Over time", [new TextRow("none", "No history yet.")]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Drive, Title = drive.Name, Groups = groups,
            Lead = drive.HasDriveWarning ? "The drive itself reports a problem. Save your files elsewhere soon." : drive.Status == HealthStatus.Unknown ? "Windows does not say how healthy it is." : $"Windows says: {drive.HealthStatusText}.",
            Buttons = _shell.Buttons(wasRead ? null : new PageButton(ButtonNames.ProbeFirmware, _pc.CheckAsAdministratorAsync, ButtonRole.Second))
        };
    }

    // ---- battery and crashes

    private Page Battery()
    {
        if (Hardware.Battery is not { IsPresent: true } battery) return new Page { Kind = PageKind.One, Icon = PageIcon.Health, Title = "No battery", Lead = WhyUnknown("HardwareInfo.Battery") is { } why ? $"This could not be checked. {why}" : string.Empty };
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Health, Title = battery.WearPercent is { } wear ? $"The battery holds {100 - wear:0}%" : TabNames.Battery,
            Lead = battery.WearPercent is null ? "How much it lost could not be read." : "Compared with when it was new.",
            Groups =
            [
                new Group(string.Empty,
                [
                    PageParts.Fact("Charged now", battery.ChargePercent is { } now ? $"{now}%" : "Unknown"), PageParts.Fact("State", battery.Status.Length > 0 ? battery.Status : "Unknown"),
                    PageParts.Fact("Holds now", battery.FullChargeCapacityMwh is { } full ? $"{full / 1000.0:0.#} Wh" : "Unknown"), PageParts.Fact("Held when new", battery.DesignCapacityMwh is { } design ? $"{design / 1000.0:0.#} Wh" : "Unknown")
                ])
            ]
        };
    }

    private string CrashesText() => WhyUnknown("HardwareInfo.RecentCrashes") is not null ? "Unknown" : Hardware.RecentCrashes.Count == 0 ? "None this week" : $"{Hardware.RecentCrashes.Count} this week";

    private Page Crashes()
    {
        List<Group> groups = [];
        groups.AddGroup("Apps, last 7 days", Hardware.RecentCrashes.GroupBy(c => c.ProductName, StringComparer.OrdinalIgnoreCase).OrderByDescending(p => p.Count()).Select(p => new Row(p.Key, NameOf(p.First()))
        {
            Picture = _pictures.For(ProgramOf(p.Key), ProgramOf(p.Key)), Path = Crash + p.Key,
            Value = p.Count() == 1 ? PageParts.Ago(p.First().TimestampUtc) : $"{p.Count()} times, {PageParts.Ago(p.Max(c => c.TimestampUtc)).ToLowerInvariant()}"
        }));
        groups.AddGroup("Shutdowns nobody asked for, last 30 days", Hardware.UnexpectedShutdownEvents.Keyed(KeyOf).Select(c => new Row(c.Key, NameOf(c.Item)) { Icon = PageIcon.Restart, Value = PageParts.Ago(c.Item.TimestampUtc), Path = Crash + c.Key }));
        if (Hardware.RecentCrashes.Count == 0) groups.Insert(0, new Group(string.Empty, [PageParts.Empty(_pc.Scan, "HardwareInfo.RecentCrashes", "No app crashed in the last 7 days.")]));
        if (Hardware.UnexpectedShutdownEvents.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_pc.Scan, "HardwareInfo.UnexpectedShutdownEvents", "No unexpected shutdown in the last 30 days.")]));
        return new Page { Kind = PageKind.Hub, Title = TabNames.Crashes, Groups = groups };
    }

    private static string NameOf(ReliabilityEvent crash) => crash.ProductName.Length > 0 ? crash.ProductName : "Turned off without shutting down";

    private static string ProgramOf(string file) => file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? file[..^4] : file;

    private static string KindOf(ReliabilityEvent crash) => crash.Source.Contains("Hang", StringComparison.OrdinalIgnoreCase) ? "Stopped answering" : "Crashed";

    private Page CrashPage(ReliabilityEvent crash)
    {
        if (crash.ProductName.Length == 0) return new Page { Kind = PageKind.One, Icon = PageIcon.Restart, Title = NameOf(crash), Lead = $"{Details.When(crash.TimestampUtc)}." };
        var all = Hardware.RecentCrashes.FindAll(c => c.ProductName.Equals(crash.ProductName, StringComparison.OrdinalIgnoreCase));
        List<Group> groups = [];
        if (AppsPages.PathOf(ProgramOf(crash.ProductName), _pc.Scan?.SoftwareInventory) is { } app) groups.Add(new Group(string.Empty, [new Row("app", ProgramOf(crash.ProductName)) { Picture = _pictures.For(ProgramOf(crash.ProductName), ProgramOf(crash.ProductName)), Path = app }]));
        var kinds = all.Select(KindOf).Distinct(StringComparer.Ordinal).ToList();
        groups.AddGroup(kinds.Count == 1 ? $"{kinds[0]}, last 7 days" : "Last 7 days", all.OrderByDescending(c => c.TimestampUtc).Select((c, i) => new Row($"{i}", Details.When(c.TimestampUtc)) { Value = kinds.Count == 1 ? string.Empty : KindOf(c) }));
        groups.AddTechnical(_shell, all.Select(c => c.Summary).Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).Take(3).Select((s, i) => new TextRow($"said{i}", s)));
        return new Page { Kind = PageKind.One, Picture = _pictures.For(ProgramOf(crash.ProductName), ProgramOf(crash.ProductName)), Icon = PageIcon.Warning, Title = NameOf(crash), Groups = groups };
    }
}
