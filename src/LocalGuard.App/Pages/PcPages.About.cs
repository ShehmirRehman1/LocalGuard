using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// What the PC is made of, and its drivers
public sealed partial class PcPages
{
    private const string Unknown = "Unknown";

    private Page About()
    {
        if (_pc.Scan is not { } scan) return new Page { Kind = PageKind.One, Icon = PageIcon.Computer, Title = TabNames.AboutThisPc, Lead = "Not looked yet." };
        var (os, pc) = (scan.OsInfo, scan.HardwareInfo);
        var model = $"{pc.Manufacturer} {pc.Model}".Trim();
        List<Group> groups =
        [
            new Group("Windows", [PageParts.Fact("Version", Known(os.Version)), PageParts.Fact("Build", Known(os.Build)), PageParts.Fact("Made for", Known(os.Architecture)),
                os.LifecycleStatus switch
                {
                    OsLifecycleStatus.Supported => PageParts.Fact("Gets security updates", "Yes", Tone.Good), OsLifecycleStatus.ApproachingEol => PageParts.Fact("Gets security updates", "Not much longer", Tone.Wait),
                    OsLifecycleStatus.EndOfLife => PageParts.Fact("Gets security updates", "No longer", Tone.Bad), _ => PageParts.Fact("Gets security updates", Unknown)
                }
            ]),
            new Group("Inside",
            [
                PageParts.Fact("Model", Known(model)), PageParts.Fact("Processor", Known(pc.CpuName)), PageParts.Fact("Threads", $"{pc.LogicalCores}"),
                PageParts.Fact("Processor in use", Percent(pc.CpuUtilizationPercent)), PageParts.Fact("Memory", pc.TotalMemoryGb is { } total ? $"{total:0.#} GB" : Unknown),
                PageParts.Fact("Memory in use", Percent(pc.MemoryUtilizationPercent)), PageParts.Fact("Memory free", pc.AvailableMemoryGb is { } free ? $"{free:0.#} GB" : Unknown),
                PageParts.Fact("Main board", Known(pc.Motherboard)), PageParts.Fact("BIOS", Known($"{pc.BiosVendor} {pc.BiosVersion}".Trim())), PageParts.Fact("BIOS from", Known(pc.BiosReleaseDate))
            ]) { Footer = $"As it was at the last scan, {PageParts.Ago(scan.TimestampUtc).ToLowerInvariant()}." }
        ];
        groups.Add(new Group("Memory modules", Rows(pc.RamModules, "HardwareInfo.RamModules", "Windows lists no memory module.", (m, i) => new Row($"{i}", m.Slot.Length > 0 ? m.Slot : $"Slot {i + 1}")
        {
            Value = string.Join(", ", new[] { m.CapacityGb is { } gb ? $"{gb:0.#} GB" : null, m.SpeedMhz is { } mhz ? $"{mhz} MHz" : null, m.Manufacturer }.Where(t => !string.IsNullOrWhiteSpace(t)))
        })));
        groups.Add(new Group("Graphics", Rows(pc.Gpus, "HardwareInfo.Gpus", "No graphics card was found.", (g, i) => new Row($"{i}", g.Name) { Path = $"{Graphics}{i}" })));
        groups.Add(new Group("Network", Rows(pc.NetworkAdapters, "HardwareInfo.NetworkAdapters", "No network adapter was found.", (n, i) => new Row($"{i}", n.Name) { Value = IsUp(n) ? "Connected" : "Not connected", Path = $"{Network}{i}" })) { Most = 5 });
        return new Page { Kind = PageKind.Hub, Title = Known(os.Edition), Lead = os.LifecycleNote, Groups = groups };
    }

    private IEnumerable<Row> Rows<T>(List<T> all, string fact, string none, Func<T, int, Row> describe) => all.Count == 0 ? [PageParts.Empty(_pc.Scan, fact, none)] : all.Select(describe);

    private static string Known(string text) => string.IsNullOrWhiteSpace(text) ? Unknown : text;

    private static string Percent(double? value) => value is { } percent ? $"{percent:0}%" : Unknown;

    private static bool IsUp(NetworkAdapterInfo adapter) => adapter.Status.Equals("Up", StringComparison.OrdinalIgnoreCase);

    private static Page GraphicsPage(GpuInfo card) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Computer, Title = card.Name,
        Groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Memory", card.VramGb is { } gb ? $"{gb:0.#} GB" : Unknown), PageParts.Fact("Memory in use", card.MemoryUsedMb is { } used ? SizeText.OfMb(used) : Unknown), PageParts.Fact("In use", Percent(card.UtilizationPercent)),
                PageParts.Fact("Temperature", card.TemperatureCelsius is { } heat ? $"{heat} °C" : Unknown), PageParts.Fact("Driver", Known(card.DriverVersion)), PageParts.Fact("Driver from", Known(card.DriverDate))
            ])
        ]
    };

    private static Page NetworkPage(NetworkAdapterInfo adapter) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Network, Title = adapter.Name, Lead = IsUp(adapter) ? "Connected." : $"Not connected. Windows says: {Known(adapter.Status)}.",
        Groups = [new Group(string.Empty, [PageParts.Fact("Kind", Known(adapter.Type)), PageParts.Fact("Speed", adapter.SpeedMbps is { } speed ? $"{speed:N0} Mbit/s" : Unknown), PageParts.Fact("Hardware address", Known(adapter.MacAddress))]), new Group("Addresses", [new TextRow("ip", Known(adapter.IpAddresses))])]
    };

    // ---- drivers

    private Page Drivers()
    {
        var all = Hardware.Drivers;
        var found = all.Index().Where(d => _driverSearch.Finds(d.Item.DeviceName, d.Item.Provider, d.Item.Version)).ToList();
        List<Group> groups = [];
        if (_driverSearch.IsEmpty)
        {
            groups.AddGroup("Saved copies", _pc.DriverCopies.Select(c => new Row(c.Id, PageParts.Ago(c.CreatedUtc)) { Icon = PageIcon.Archive, Value = c.DriverCount is { } count ? PageParts.Count(count, "driver") : "Not counted", Path = Copy + c.Id }), most: 3);
            groups.AddGroup("Not signed", found.Where(d => d.Item.IsSigned == false).Select(DriverRow), Tone.Wait, most: 5);
            groups.AddGroup("Older than 3 years, not from Microsoft", found.Where(d => d.Item is { IsAgingThirdPartyDriver: true, IsSigned: not false }).Select(DriverRow), most: 5, footer: "Old is not bad by itself. Look for a newer one only when the device causes trouble.");
            found.RemoveAll(d => d.Item.IsAgingThirdPartyDriver || d.Item.IsSigned == false);
        }

        groups.AddGroup(_driverSearch.IsEmpty ? "All others" : "Found", found.Select(DriverRow), most: 6, detail: $"{found.Count}");
        if (all.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_pc.Scan, "HardwareInfo.Drivers", "Windows lists no driver.")]));
        else if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("nothing", "No driver has this name.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = all.Count > 0 ? PageParts.Count(all.Count, "driver") : TabNames.Drivers, Search = all.Count > 0 ? _driverSearch : null, Groups = groups,
            Lead = _shell.Lead("A copy helps when a new driver breaks something."), Buttons = _shell.Buttons(new PageButton(ButtonNames.BackupDrivers, _pc.SaveDriversAsync))
        };
    }

    private static Row DriverRow((int Index, DriverInfo Item) driver) => new($"{driver.Index}", driver.Item.DeviceName) { Value = driver.Item.Version, Path = $"{Driver}{driver.Index}" };

    private static Page DriverPage(DriverInfo driver) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Printer, Title = driver.DeviceName,
        Groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Version", Known(driver.Version)), PageParts.Fact("Maker", Known(driver.Provider)), PageParts.Fact("From", Known(driver.DriverDate)), PageParts.Fact("Age", driver.AgeYears is { } years ? $"{years:0.#} years" : Unknown),
                PageParts.Fact("Signed", driver.IsSigned switch { true => "Yes", false => "No", null => Unknown }, driver.IsSigned == false ? Tone.Wait : Tone.Quiet)
            ])
        ]
    };

    private Page CopyPage(string id)
    {
        if (_pc.DriverCopies.FirstOrDefault(c => c.Id == id) is not { } copy) return PageParts.Gone("It is no longer there", "This copy is not in the list any more.");
        List<Group> groups = [];
        if (copy.Notes.Length > 0) groups.Add(new Group(string.Empty, [new TextRow("note", copy.Notes)]));
        groups.Add(new Group("Where it is", Directory.Exists(copy.BackupPath) ? [new TextRow("path", copy.BackupPath), _shell.Folder("folder", ButtonNames.OpenInstallFolder, copy.BackupPath)] : [new TextRow("gone", $"The folder {copy.BackupPath} is no longer there.")]));
        groups.Add(new Group("To use it", [new TextRow("1", "Open the Device Manager of Windows and find the device.", 1), new TextRow("2", "Choose Update driver, then Browse my computer.", 2), new TextRow("3", "Pick this folder.", 3)]));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Archive, Title = copy.DriverCount is { } count ? PageParts.Count(count, "driver") : "Copy of drivers", Lead = $"Saved {Converters.Details.When(copy.CreatedUtc)}.", Groups = groups };
    }
}
