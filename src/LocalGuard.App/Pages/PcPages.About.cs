using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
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
                PageParts.Fact("Main board", Known(pc.Motherboard)), PageParts.Fact("BIOS", Known($"{pc.BiosVendor} {pc.BiosVersion}".Trim())), PageParts.Fact("BIOS from", Known(Details.Day(pc.BiosReleaseDate)))
            ])
        ];
        groups.Add(new Group("Memory modules", Rows(pc.RamModules, "HardwareInfo.RamModules", "Windows lists no memory module.", (m, i) => new Row($"{i}", m.Slot.Length > 0 ? m.Slot : $"Slot {i + 1}")
        {
            Value = string.Join(", ", new[] { m.CapacityGb is { } gb ? $"{gb:0.#} GB" : null, m.SpeedMhz is { } mhz ? $"{mhz} MHz" : null, m.Manufacturer }.Where(t => !string.IsNullOrWhiteSpace(t) && t != Unknown))
        })));
        groups.Add(new Group("Graphics", Rows(pc.Gpus.Keyed(g => g.Name), "HardwareInfo.Gpus", "No graphics card was found.", (g, _) => new Row(g.Key, g.Item.Name) { Path = Graphics + g.Key })));
        groups.Add(new Group("Network", Rows([.. Adapters.Where(n => !IsVirtual(n.Item)).OrderByDescending(n => IsUp(n.Item))], "HardwareInfo.NetworkAdapters", "No network adapter was found.", (n, _) => AdapterRow(n))));
        groups.AddGroup("Network, made by Windows", Adapters.Where(n => IsVirtual(n.Item)).OrderByDescending(n => IsUp(n.Item)).Select(AdapterRow));
        return new Page { Kind = PageKind.Hub, Title = Known(os.Edition), Lead = os.LifecycleNote, Groups = groups };
    }

    private IEnumerable<Row> Rows<T>(List<T> all, string fact, string none, Func<T, int, Row> describe) => all.Count == 0 ? [PageParts.Empty(_pc.Scan, fact, none)] : all.Select(describe);

    private static string Known(string text) => string.IsNullOrWhiteSpace(text) ? Unknown : text;

    private static string Percent(double? value) => value is { } percent ? $"{percent:0}%" : Unknown;

    private static bool IsUp(NetworkAdapterInfo adapter) => adapter.Status.Equals("Up", StringComparison.OrdinalIgnoreCase);

    /// <summary>Made by Windows for virtual machines, Linux or sharing, so nobody plugged it in.</summary>
    private static bool IsVirtual(NetworkAdapterInfo adapter) =>
        adapter.Name.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase) || adapter.Name.StartsWith("vSwitch", StringComparison.OrdinalIgnoreCase) || adapter.Name.Contains("* ", StringComparison.Ordinal);

    private static Row AdapterRow((string Key, NetworkAdapterInfo Item) adapter) => new(adapter.Key, adapter.Item.Name) { Value = IsUp(adapter.Item) ? "Connected" : "Not connected", Path = Network + adapter.Key };

    private static Page GraphicsPage(GpuInfo card) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Computer, Title = card.Name,
        Groups =
        [
            new Group(string.Empty, new[]
            {
                PageParts.Fact("Memory", card.VramGb is { } gb ? $"{gb:0.#} GB" : Unknown), PageParts.Fact("Memory in use", card.MemoryUsedMb is { } used ? SizeText.OfMb(used) : Unknown), PageParts.Fact("In use", Percent(card.UtilizationPercent)),
                PageParts.Fact("Temperature", card.TemperatureCelsius is { } heat ? $"{heat} °C" : Unknown), PageParts.Fact("Driver", Known(card.DriverVersion)), PageParts.Fact("Driver from", Known(Details.Day(card.DriverDate)))
            }.Where(fact => fact.Value != Unknown)) // most cards tell Windows only some of it
        ]
    };

    private Page NetworkPage(NetworkAdapterInfo adapter)
    {
        var addresses = adapter.IpAddresses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var used = addresses.Where(a => !a.Contains(':', StringComparison.Ordinal)).ToList(); // the short ones, as on the box of a router
        List<Row> facts = [PageParts.Fact("Kind", adapter.Type == "Wireless80211" ? "Wi-Fi" : Known(adapter.Type))];
        if (adapter.SpeedMbps is { } speed) facts.Add(PageParts.Fact("Speed", $"{speed:N0} Mbit/s"));
        facts.AddRange(used.Select((a, i) => new Row($"address{i}", used.Count == 1 ? "Address" : $"Address {i + 1}") { Value = a }));
        if (Known(adapter.MacAddress) != Unknown) facts.Add(PageParts.Fact("Hardware address", adapter.MacAddress));
        List<Group> groups = [new Group(string.Empty, facts)];
        groups.AddTechnical(_shell, addresses.Except(used, StringComparer.OrdinalIgnoreCase).Select((a, i) => new TextRow($"inside{i}", $"Address: {a}")));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Network, Title = adapter.Name, Lead = IsUp(adapter) ? "Connected." : "Not connected.", Groups = groups };
    }

    // ---- drivers

    private Page Drivers()
    {
        var all = AllDrivers;
        var found = all.Where(d => _driverSearch.Finds(d.Item.DeviceName, d.Item.Provider, d.Item.Version)).ToList();
        List<Group> groups = [];
        if (_driverSearch.IsEmpty)
        {
            groups.AddGroup("Saved copies", _pc.DriverCopies.Select(c => new Row(c.Id, PageParts.Ago(c.CreatedUtc)) { Icon = PageIcon.Archive, Value = c.DriverCount is { } count ? Words.Count(count, "driver") : "Not counted", Path = Copy + c.Id }));
            groups.AddGroup("Not signed", found.Where(d => d.Item.IsSigned == false).Select(DriverRow), Tone.Wait);
            groups.AddGroup("Older than 3 years, not from Microsoft", found.Where(d => d.Item is { IsAgingThirdPartyDriver: true, IsSigned: not false }).Select(DriverRow));
            found.RemoveAll(d => IsOdd(d.Item));
        }

        if (_driverSearch.IsEmpty)
        {
            var kinds = found.GroupBy(d => DriverKinds.Of(d.Item.DeviceClass), StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
            groups.AddGroup(groups.Exists(g => g.Heading != "Saved copies") ? "All others" : kinds.Count > 1 ? "By kind" : "All", kinds.Count == 1 ? found.Select(DriverRow) : kinds.Select(g => new Row(g.Key, g.Key) { Value = Words.Count(g.Count(), "driver"), Path = DriverKind + g.Key }));
        }
        else
        {
            groups.AddGroup("Found", found.Select(DriverRow), detail: $"{found.Count}");
        }

        if (all.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_pc.Scan, "HardwareInfo.Drivers", "Windows lists no driver.")]));
        else if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("nothing", "No driver has this name.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "driver") : TabNames.Drivers, Search = all.Count > 0 ? _driverSearch : null, Groups = groups,
            Lead = string.Empty, Buttons = _shell.Buttons(new PageButton(ButtonNames.BackupDrivers, _pc.SaveDriversAsync))
        };
    }

    /// <summary>Has its own place above the kinds.</summary>
    private static bool IsOdd(DriverInfo driver) => driver.IsAgingThirdPartyDriver || driver.IsSigned == false;

    private Page DriversOfKind(string kind)
    {
        var found = AllDrivers.Where(d => !IsOdd(d.Item) && DriverKinds.Of(d.Item.DeviceClass) == kind).ToList();
        return found.Count == 0 ? PageParts.Gone("It is no longer there") : new Page { Kind = PageKind.One, Icon = PageIcon.Chip, Title = kind, Groups = [new Group(string.Empty, found.Select(DriverRow))] };
    }

    private static Row DriverRow((string Key, DriverInfo Item) driver) => new(driver.Key, driver.Item.DeviceName) { Value = driver.Item.Version, Path = Driver + driver.Key };

    private Row DeviceManager() => new("windows", ButtonNames.OpenDeviceManager) { Outside = () => _shell.OpenWindows(WindowsPages.DeviceManager) };

    private Page DriverPage(DriverInfo driver) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Chip, Title = driver.DeviceName,
        Groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Version", Known(driver.Version)), PageParts.Fact("Maker", Known(driver.Provider)), PageParts.Fact("From", Known(Details.Day(driver.DriverDate))), PageParts.Fact("Age", driver.AgeYears is not { } years ? Unknown : years < 1 ? "Under a year" : Words.Count((int)years, "year")),
                PageParts.Fact("Signed", driver.IsSigned switch { true => "Yes", false => "No", null => Unknown }, driver.IsSigned == false ? Tone.Wait : Tone.Quiet)
            ]),
            new Group(string.Empty, [DeviceManager()])
        ]
    };

    private Page CopyPage(string id)
    {
        if (_pc.DriverCopies.FirstOrDefault(c => c.Id == id) is not { } copy) return PageParts.Gone("It is no longer there");
        List<Group> groups = [];
        if (copy.Notes.Length > 0) groups.Add(new Group(string.Empty, [new TextRow("note", copy.Notes)]));
        groups.Add(new Group("Where it is", Directory.Exists(copy.BackupPath) ? [new TextRow("path", copy.BackupPath), _shell.Folder("folder", ButtonNames.OpenInstallFolder, copy.BackupPath)] : [new TextRow("gone", $"The folder {copy.BackupPath} is no longer there.")]));
        groups.Add(new Group("To use it", [new TextRow("1", "Right-click the device and choose Update driver, then Browse my computer.", 1), new TextRow("2", "Pick this folder.", 2), DeviceManager()]));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Archive, Title = copy.DriverCount is { } count ? Words.Count(count, "driver") : "Copy of drivers", Lead = $"Saved {Details.When(copy.CreatedUtc)}.", Groups = groups };
    }
}
