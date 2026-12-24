using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;

namespace LocalGuard.App.Pages;

// What starts by itself, listens to the network or runs inside the browser and Windows
public sealed partial class SecurityPages
{
    private static string Signed(bool? isSigned) => isSigned switch { true => "Signed", false => "Not signed", null => NotKnown };

    private static Tone SignedTone(bool? isSigned) => isSigned == false ? Tone.Wait : Tone.Quiet;

    private Page Starts()
    {
        var apps = Now.StartupEntries.Index().Where(a => _startSearch.Finds(a.Item.Name, a.Item.Publisher ?? string.Empty, a.Item.Command, a.Item.Location)).ToList();
        var services = Now.ThirdPartyServices.Index().Where(s => _startSearch.Finds(s.Item.DisplayName, s.Item.Publisher ?? string.Empty, s.Item.ImagePath)).ToList();
        var tasks = Now.ScheduledTasks.Index().Where(t => _startSearch.Finds(t.Item.TaskName, t.Item.Action, t.Item.Author)).ToList();
        List<Group> groups = [];
        groups.AddGroup("In an unusual place", apps.Where(a => a.Item.IsUnusual).Select(AppRow), Tone.Wait, most: 6);
        groups.AddGroup("Apps", apps.Where(a => !a.Item.IsUnusual).Select(AppRow), most: 5);
        groups.AddGroup("Services", services.Select(s => new Row($"{s.Index}", s.Item.DisplayName) { Picture = _pictures.For(s.Item.DisplayName, s.Item.ServiceName), Value = Signed(s.Item.IsAuthenticodeSigned), Tone = SignedTone(s.Item.IsAuthenticodeSigned), Path = $"{Service}{s.Index}" }), most: 5);
        groups.AddGroup("Planned tasks", tasks.Select(t => new Row($"{t.Index}", t.Item.TaskName) { Picture = _pictures.For(t.Item.TaskName, t.Item.TaskName), Value = Signed(t.Item.IsAuthenticodeSigned), Tone = SignedTone(t.Item.IsAuthenticodeSigned), Path = $"{PlannedTask}{t.Index}" }), most: 5);
        var all = Now.StartupEntries.Count + Now.ThirdPartyServices.Count + Now.ScheduledTasks.Count;
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [all > 0 ? new TextRow("nothing", "Nothing has this name.") : PageParts.Empty(_security.Scan, "SecurityPosture.StartupEntries", "Nothing from other companies starts by itself.")]));
        var unsigned = Now.StartupEntries.Count(a => a.IsAuthenticodeSigned == false) + Now.ThirdPartyServices.Count(s => s.IsAuthenticodeSigned == false) + Now.ScheduledTasks.Count(t => t.IsAuthenticodeSigned == false);
        return new Page
        {
            Kind = PageKind.Hub, Title = all > 0 ? $"{Words.Count(all, "program")} {(all == 1 ? "starts" : "start")} by themselves" : TabNames.StartsWithWindows, Search = all > 0 ? _startSearch : null, Groups = groups,
            Lead = unsigned > 0 ? $"{unsigned} without a signature of the maker." : string.Empty
        };
    }

    private Row AppRow((int Index, StartupEntry Item) app) => new($"{app.Index}", app.Item.Name) { Picture = _pictures.For(app.Item.Name, app.Item.Name), Value = Signed(app.Item.IsAuthenticodeSigned), Tone = SignedTone(app.Item.IsAuthenticodeSigned), Path = $"{StartApp}{app.Index}" };

    private Row FolderOf(string command) => new("folder", ButtonNames.OpenInstallFolder) { Icon = PageIcon.Folder, Outside = () => _security.OpenFolderOf(command) };

    private PageButton OpenWindows(WindowsPage page) => new(ButtonNames.OpenInWindows, () => _shell.OpenWindows(page));

    private Page StartAppPage(StartupEntry app)
    {
        List<Group> groups = [];
        if (app.IsUnusual) groups.Add(new Group("Unusual place", [new TextRow("why", app.WhyUnusual)]) { Sign = Tone.Wait });
        groups.Add(new Group(string.Empty, [PageParts.Fact("Made by", app.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(app.IsAuthenticodeSigned), SignedTone(app.IsAuthenticodeSigned)), PageParts.Fact("Starts from", app.Location), FolderOf(app.Command)]));
        List<Row> technical = [new TextRow("command", app.Command)];
        if (app.ResolvedTargetPath is { Length: > 0 } file && !app.Command.Contains(file, StringComparison.OrdinalIgnoreCase)) technical.Add(new TextRow("file", $"Starts {file}"));
        groups.AddTechnical(_shell, technical);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(app.Name, app.Name), Icon = PageIcon.Startup, Title = app.Name, Lead = _shell.Lead(string.Empty), Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.StartupApps)) };
    }

    private Page ServicePage(ServiceSecurityEntry service)
    {
        List<Group> groups = [new Group(string.Empty, [PageParts.Fact("Made by", service.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(service.IsAuthenticodeSigned), SignedTone(service.IsAuthenticodeSigned)), PageParts.Fact("Starts", service.StartType == "Auto" ? "With Windows" : service.StartType), FolderOf(service.ImagePath)]), ToSwitchOff($"Find {service.DisplayName}, open it and set the startup type to Disabled.")];
        groups.AddTechnical(_shell, [new TextRow("name", $"Name of the service: {service.ServiceName}"), new TextRow("file", service.ImagePath)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(service.DisplayName, service.ServiceName), Icon = PageIcon.Startup, Title = service.DisplayName, Lead = _shell.Lead(string.Empty), Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.Services)) };
    }

    private static Group ToSwitchOff(string how) => new("To switch it off", [new TextRow("off", how)]);

    /// <summary>Windows writes the time in the language of this PC.</summary>
    private static string NextRunOf(ScheduledTaskEntry task) =>
        task.NextRun is "" or "N/A" ? "None planned"
        : DateTime.TryParse(task.NextRun, CultureInfo.CurrentCulture, out var time) || DateTime.TryParse(task.NextRun, CultureInfo.InvariantCulture, out time) ? Details.Next(time) : task.NextRun;

    private Page TaskPage(ScheduledTaskEntry task)
    {
        List<Group> groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Next run", NextRunOf(task)), PageParts.Fact("State", task.State.Length > 0 ? task.State : NotKnown), PageParts.Fact("Made by", task.Author is "" or "N/A" ? NotKnown : task.Author[(task.Author.IndexOf('\\') + 1)..]),
                PageParts.Fact("Signature", task.Publisher is { Length: > 0 } publisher ? publisher : Signed(task.IsAuthenticodeSigned), SignedTone(task.IsAuthenticodeSigned)), FolderOf(task.Action)
            ]),
            ToSwitchOff($"Find {task.TaskName}{(task.Path.Trim('\\').Split('\\') is { Length: > 1 } folders ? $" in the folder {string.Join(" > ", folders[..^1])}" : string.Empty)}, right-click it and choose Disable.")
        ];
        groups.AddTechnical(_shell, [new TextRow("action", task.Action)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(task.TaskName, task.TaskName), Icon = PageIcon.Time, Title = task.TaskName, Lead = _shell.Lead(string.Empty), Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.TaskScheduler)) };
    }

    // ---- network

    private Page Network()
    {
        var all = Now.NetworkListeners.Index().OrderBy(l => l.Item.ProcessName, StringComparer.OrdinalIgnoreCase).ThenBy(l => l.Item.Port).GroupBy(l => l.Item.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
        var outside = all.Where(p => p.Any(l => l.Item.IsExposedExternally)).ToList();
        List<Group> groups = [];
        var apps = outside.Where(p => !WindowsParts.Has(p.Key)).ToList();
        groups.AddGroup("From your network", apps.Select(p => ProgramRow([.. p.Where(l => l.Item.IsExposedExternally)])), most: 8);
        groups.AddGroup("Parts of Windows", outside.Except(apps).Select(p => ProgramRow([.. p.Where(l => l.Item.IsExposedExternally)])), most: 3);
        groups.AddGroup("Only from this PC", all.Except(outside).Select(p => ProgramRow([.. p])), most: 4);
        if (all.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_security.Scan, "SecurityPosture.NetworkListeners", "No program waits for connections.")]));
        groups.Add(new Group("Changed web addresses", Now.CustomHostsEntries.Count > 0 ? Now.CustomHostsEntries.Select((h, i) => new TextRow($"{i}", h)) : [PageParts.Empty(_security.Scan, "SecurityPosture.CustomHostsEntries", "None.")]) { Most = 5 });
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.NetworkAccess, Groups = groups,
            Lead = _security.Scan is null || all.Count == 0 ? string.Empty : apps.Count == 0 ? "Only Windows itself waits for connections from other devices." : $"{Words.Count(apps.Count, "program")} {(apps.Count == 1 ? "waits" : "wait")} for connections from other devices."
        };
    }

    private Row ProgramRow(List<(int Index, NetworkListenerEntry Item)> ports)
    {
        var numbers = ports.Select(p => p.Item.Port).Distinct().Order().ToList();
        return new Row($"{ports[0].Index}", NameOf(ports[0].Item))
        {
            Picture = _pictures.For(NameOf(ports[0].Item), ports[0].Item.ProcessName), Path = $"{Port}{ports[0].Index}",
            Value = numbers.Count == 1 ? $"Port {numbers[0]}" : numbers.Count > 3 ? Words.Count(numbers.Count, "port") : $"Ports {string.Join(", ", numbers)}"
        };
    }

    private static string NameOf(NetworkListenerEntry listener) => listener.ProcessName.Length > 0 ? listener.ProcessName : "Unknown program";

    private Page PortPage(NetworkListenerEntry listener)
    {
        var ports = Now.NetworkListeners.Where(l => l.ProcessName.Equals(listener.ProcessName, StringComparison.OrdinalIgnoreCase)).OrderBy(l => l.Port).ToList();
        List<Group> groups = [];
        groups.AddGroup("From your network", PortFacts(ports.Where(p => p.IsExposedExternally)), Tone.Wait, most: 8);
        groups.AddGroup("Only from this PC", PortFacts(ports.Where(p => !p.IsExposedExternally)), most: 4);
        groups.AddTechnical(_shell, ports.Select((p, i) => new TextRow($"{i}", $"{p.Protocol} {p.LocalAddress}, port {p.Port}, process number {p.ProcessId}")));
        return new Page { Kind = PageKind.One, Picture = _pictures.For(NameOf(listener), listener.ProcessName), Icon = PageIcon.Network, Title = NameOf(listener), Groups = groups };

        static IEnumerable<Row> PortFacts(IEnumerable<NetworkListenerEntry> entries) => entries.GroupBy(p => (p.Port, p.Protocol)).Select(p => PageParts.Fact($"Port {p.Key.Port}", p.Key.Protocol));
    }

    // ---- browser add-ons and driver files

    private Page AddOns()
    {
        var all = Now.BrowserExtensions.Index().OrderBy(e => e.Item.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        List<Group> groups = [];
        groups.AddGroup("Not from a store", all.Where(e => e.Item.IsOutsideStore).Select(AddOnRow), Tone.Wait);
        foreach (var browser in all.Where(e => !e.Item.IsOutsideStore).GroupBy(e => e.Item.Browser, StringComparer.OrdinalIgnoreCase)) groups.AddGroup(browser.Key, browser.Select(AddOnRow), most: 6);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_security.Scan, "SecurityPosture.BrowserExtensions", "No browser has one.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "browser add-on") : TabNames.BrowserAddOns, Groups = groups };
    }

    private Row AddOnRow((int Index, BrowserExtension Item) addOn)
    {
        var state = addOn.Item.IsOn switch { true => "On", false => "Off", null => NotKnown };
        var isInSeveralProfiles = Now.BrowserExtensions.Count(e => e.Id == addOn.Item.Id && e.Browser == addOn.Item.Browser) > 1;
        return new Row($"{addOn.Index}", addOn.Item.Name) { Value = isInSeveralProfiles ? $"{addOn.Item.Profile}, {state}" : state, Path = $"{AddOn}{addOn.Index}" };
    }

    private Page AddOnPage(BrowserExtension addOn)
    {
        List<Group> groups =
        [
            addOn.Abilities.Count > 0 ? new Group("It may", addOn.Abilities.Select((a, i) => new TextRow($"{i}", Capital(a)))) : new Group("It may", [new TextRow("little", "Nothing far-reaching.")]),
            new Group(string.Empty, [PageParts.Fact("Browser", addOn.Browser), PageParts.Fact("Profile", addOn.Profile.Length > 0 ? addOn.Profile : NotKnown), PageParts.Fact("Version", addOn.Version.Length > 0 ? addOn.Version : NotKnown), PageParts.Fact("Now", Capital(addOn.DescribeState()))])
        ];
        groups.Add(new Group("To remove it", [new TextRow("remove", $"In the menu of {addOn.Browser}, choose Extensions.")]));
        groups.AddTechnical(_shell, [new TextRow("id", addOn.Id)]);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Web, Title = addOn.Name, Lead = $"{Capital(addOn.DescribeOrigin())}.", Groups = groups };
    }

    private static string Capital(string text) => text.Length == 0 ? text : char.ToUpperInvariant(text[0]) + text[1..];

    private Page DriverFiles()
    {
        var all = Now.KernelDrivers;
        var found = all.Index().Where(d => _driverSearch.Finds(d.Item.Path)).OrderBy(d => Path.GetFileName(d.Item.Path), StringComparer.OrdinalIgnoreCase).ToList();
        List<Group> groups = [];
        groups.AddGroup("Running", found.Where(d => d.Item.IsRunning).Select(DriverFileRow), most: 6, detail: $"{found.Count(d => d.Item.IsRunning)}");
        groups.AddGroup("Not running", found.Where(d => !d.Item.IsRunning).Select(DriverFileRow), most: 4, detail: $"{found.Count(d => !d.Item.IsRunning)}");
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [all.Count > 0 ? new TextRow("nothing", "No driver file has this name.") : PageParts.Empty(_security.Scan, "SecurityPosture.KernelDrivers", "Windows lists none.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "driver file") : TabNames.DriverFiles, Search = all.Count > 0 ? _driverSearch : null, Groups = groups };
    }

    private static Row DriverFileRow((int Index, KernelDriverFile Item) driver) => new($"{driver.Index}", Path.GetFileName(driver.Item.Path)) { Path = $"{DriverFile}{driver.Index}" };

    private Page DriverFilePage(KernelDriverFile driver)
    {
        List<Group> groups = [new Group("Where it is", [new TextRow("path", driver.Path), FolderOf(driver.Path)])];
        groups.AddTechnical(_shell, [new TextRow("hash", driver.ShortHash.Length > 0 ? $"Fingerprint: {driver.ShortHash}" : "Its fingerprint could not be read, so it was not compared.")]);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Chip, Title = Path.GetFileName(driver.Path), Lead = driver.IsRunning ? "Running now." : "Not running.", Groups = groups };
    }
}
