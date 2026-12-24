using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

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
        groups.AddGroup("In an unusual place", apps.Where(a => a.Item.IsUnusual).Select(AppRow), Tone.Wait, most: 6, footer: "Normal PCs have nothing there, and malware likes these places.");
        groups.AddGroup("Apps", apps.Where(a => !a.Item.IsUnusual).Select(AppRow), most: 5);
        groups.AddGroup("Services", services.Select(s => new Row($"{s.Index}", s.Item.DisplayName) { Picture = _pictures.For(s.Item.DisplayName, s.Item.ServiceName), Value = Signed(s.Item.IsAuthenticodeSigned), Tone = SignedTone(s.Item.IsAuthenticodeSigned), Path = $"{Service}{s.Index}" }), most: 5);
        groups.AddGroup("Planned tasks", tasks.Select(t => new Row($"{t.Index}", t.Item.TaskName) { Picture = _pictures.For(t.Item.TaskName, t.Item.TaskName), Value = Signed(t.Item.IsAuthenticodeSigned), Tone = SignedTone(t.Item.IsAuthenticodeSigned), Path = $"{PlannedTask}{t.Index}" }), most: 5);
        var all = Now.StartupEntries.Count + Now.ThirdPartyServices.Count + Now.ScheduledTasks.Count;
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [all > 0 ? new TextRow("nothing", "Nothing has this name.") : PageParts.Empty(_security.Scan, "SecurityPosture.StartupEntries", "Nothing from other companies starts by itself.")]));
        var unsigned = Now.StartupEntries.Count(a => a.IsAuthenticodeSigned == false) + Now.ThirdPartyServices.Count(s => s.IsAuthenticodeSigned == false) + Now.ScheduledTasks.Count(t => t.IsAuthenticodeSigned == false);
        return new Page
        {
            Kind = PageKind.Hub, Title = all > 0 ? $"{PageParts.Count(all, "program")} {(all == 1 ? "starts" : "start")} by themselves" : TabNames.StartsWithWindows, Search = all > 0 ? _startSearch : null, Groups = groups,
            Lead = unsigned > 0 ? $"{unsigned} without a signature of the maker. Small tools often have none." : "Parts of Windows itself are left out."
        };
    }

    private Row AppRow((int Index, StartupEntry Item) app) => new($"{app.Index}", app.Item.Name) { Picture = _pictures.For(app.Item.Name, app.Item.Name), Value = Signed(app.Item.IsAuthenticodeSigned), Tone = SignedTone(app.Item.IsAuthenticodeSigned), Path = $"{StartApp}{app.Index}" };

    private Row FolderOf(string command) => new("folder", ButtonNames.OpenInstallFolder) { Icon = PageIcon.Folder, Outside = () => _security.OpenFolderOf(command) };

    private Page StartAppPage(StartupEntry app)
    {
        List<Group> groups = [];
        if (app.IsUnusual) groups.Add(new Group("Unusual place", [new TextRow("why", app.WhyUnusual)]) { Sign = Tone.Wait });
        groups.Add(new Group(string.Empty, [PageParts.Fact("Made by", app.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(app.IsAuthenticodeSigned), SignedTone(app.IsAuthenticodeSigned)), PageParts.Fact("Starts from", app.Location), FolderOf(app.Command)]));
        groups.Add(new Group("To switch it off", [new TextRow("1", "Open the Windows settings and choose Apps, then Startup.", 1), new TextRow("2", "Turn it off there. If it is not in that list, look in the settings of the app itself.", 2)]));
        List<Row> technical = [new TextRow("command", app.Command)];
        if (app.ResolvedTargetPath is { Length: > 0 } file && !app.Command.Contains(file, StringComparison.OrdinalIgnoreCase)) technical.Add(new TextRow("file", $"Starts {file}"));
        groups.AddTechnical(_shell, technical);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(app.Name, app.Name), Icon = PageIcon.Startup, Title = app.Name, Lead = "Starts when you sign in.", Groups = groups };
    }

    private Page ServicePage(ServiceSecurityEntry service)
    {
        List<Group> groups = [new Group(string.Empty, [PageParts.Fact("Made by", service.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(service.IsAuthenticodeSigned), SignedTone(service.IsAuthenticodeSigned)), PageParts.Fact("Starts", service.StartType), FolderOf(service.ImagePath)]) { Footer = "Leave a service on unless you know what needs it. Uninstalling its app removes it." }];
        groups.AddTechnical(_shell, [new TextRow("name", $"Name of the service: {service.ServiceName}"), new TextRow("file", service.ImagePath)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(service.DisplayName, service.ServiceName), Icon = PageIcon.Startup, Title = service.DisplayName, Lead = "Runs in the background, also when nobody is signed in.", Groups = groups };
    }

    private Page TaskPage(ScheduledTaskEntry task)
    {
        List<Group> groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Next run", task.NextRun is "" or "N/A" ? "None planned" : task.NextRun), PageParts.Fact("State", task.State.Length > 0 ? task.State : NotKnown), PageParts.Fact("Made by", task.Author is "" or "N/A" ? NotKnown : task.Author),
                PageParts.Fact("Signature", task.Publisher is { Length: > 0 } publisher ? publisher : Signed(task.IsAuthenticodeSigned), SignedTone(task.IsAuthenticodeSigned)), FolderOf(task.Action)
            ]),
            new Group("To switch it off", [new TextRow("1", "Press the Windows key, type Task Scheduler and open it.", 1), new TextRow("2", $"Find {task.Path}, right-click it and choose Disable.", 2)])
        ];
        groups.AddTechnical(_shell, [new TextRow("action", task.Action)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(task.TaskName, task.TaskName), Icon = PageIcon.Time, Title = task.TaskName, Lead = "Windows starts it at fixed times or events.", Groups = groups };
    }

    // ---- network

    private Page Network()
    {
        var all = Now.NetworkListeners.Index().OrderBy(l => l.Item.ProcessName, StringComparer.OrdinalIgnoreCase).ThenBy(l => l.Item.Port).ToList();
        var outside = all.Where(l => l.Item.IsExposedExternally).ToList();
        List<Group> groups = [];
        groups.AddGroup("From your network", outside.Select(PortRow), most: 6, footer: "Windows Firewall may still keep others out.");
        groups.AddGroup("Only from this PC", all.Where(l => !l.Item.IsExposedExternally).Select(PortRow), most: 4);
        if (all.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_security.Scan, "SecurityPosture.NetworkListeners", "No program waits for connections.")]));
        groups.Add(new Group("Changed web addresses", Now.CustomHostsEntries.Count > 0 ? Now.CustomHostsEntries.Select((h, i) => new TextRow($"{i}", h)) : [PageParts.Empty(_security.Scan, "SecurityPosture.CustomHostsEntries", "None.")]) { Most = 5, Footer = "Entries of the hosts file. They send a web address somewhere else, which some developer tools and ad blockers do on purpose." });
        var programs = outside.Select(l => l.Item.ProcessName).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.NetworkAccess, Groups = groups,
            Lead = _security.Scan is null || all.Count == 0 ? string.Empty : programs == 0 ? "No program can be reached from outside." : $"{PageParts.Count(programs, "program")} {(programs == 1 ? "waits" : "wait")} for connections from other devices."
        };
    }

    private Row PortRow((int Index, NetworkListenerEntry Item) listener) => new($"{listener.Index}", listener.Item.ProcessName.Length > 0 ? listener.Item.ProcessName : "Unknown program") { Value = $"Port {listener.Item.Port}", Path = $"{Port}{listener.Index}" };

    private static Page PortPage(NetworkListenerEntry listener) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Network, Title = listener.ProcessName.Length > 0 ? listener.ProcessName : "Unknown program", Lead = listener.IsExposedExternally ? "Other devices in your network can try to connect to it." : "Only programs on this PC can connect to it.",
        Groups = [new Group(string.Empty, [PageParts.Fact("Port", $"{listener.Port}"), PageParts.Fact("Protocol", listener.Protocol), PageParts.Fact("Address", listener.LocalAddress), PageParts.Fact("Process number", $"{listener.ProcessId}")]) { Footer = "Do not know it? Search the web for its name, or scan for malware." }]
    };

    // ---- browser add-ons and driver files

    private Page AddOns()
    {
        var all = Now.BrowserExtensions.Index().OrderBy(e => e.Item.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        List<Group> groups = [];
        groups.AddGroup("Not from a store", all.Where(e => e.Item.IsOutsideStore).Select(AddOnRow), Tone.Wait, footer: "Check that you know them.");
        foreach (var browser in all.Where(e => !e.Item.IsOutsideStore).GroupBy(e => e.Item.Browser, StringComparer.OrdinalIgnoreCase)) groups.AddGroup(browser.Key, browser.Select(AddOnRow), most: 6);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_security.Scan, "SecurityPosture.BrowserExtensions", "No browser has one.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? PageParts.Count(all.Count, "browser add-on") : TabNames.BrowserAddOns, Lead = "To remove one, open the menu of the browser and choose Extensions.", Groups = groups };
    }

    private static Row AddOnRow((int Index, BrowserExtension Item) addOn) => new($"{addOn.Index}", addOn.Item.Name) { Value = addOn.Item.IsOn switch { true => "On", false => "Off", null => NotKnown }, Path = $"{AddOn}{addOn.Index}" };

    private Page AddOnPage(BrowserExtension addOn)
    {
        List<Group> groups =
        [
            addOn.Abilities.Count > 0 ? new Group("It may", addOn.Abilities.Select((a, i) => new TextRow($"{i}", Capital(a)))) : new Group("It may", [new TextRow("little", "Nothing far-reaching.")]),
            new Group(string.Empty, [PageParts.Fact("Browser", addOn.Browser), PageParts.Fact("Profile", addOn.Profile.Length > 0 ? addOn.Profile : NotKnown), PageParts.Fact("Version", addOn.Version.Length > 0 ? addOn.Version : NotKnown), PageParts.Fact("Now", Capital(addOn.DescribeState()))])
        ];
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
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? PageParts.Count(all.Count, "driver file") : TabNames.DriverFiles, Lead = $"Each is compared with drivers that attackers use. A match is shown under {TabNames.KnownHoles}.", Search = all.Count > 0 ? _driverSearch : null, Groups = groups };
    }

    private static Row DriverFileRow((int Index, KernelDriverFile Item) driver) => new($"{driver.Index}", Path.GetFileName(driver.Item.Path)) { Path = $"{DriverFile}{driver.Index}" };

    private Page DriverFilePage(KernelDriverFile driver)
    {
        List<Group> groups = [new Group("Where it is", [new TextRow("path", driver.Path)])];
        groups.AddTechnical(_shell, [new TextRow("hash", driver.ShortHash.Length > 0 ? $"Fingerprint: {driver.ShortHash}" : "Its fingerprint could not be read, so it was not compared.")]);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Printer, Title = Path.GetFileName(driver.Path), Lead = driver.IsRunning ? "Running now." : "Not running.", Groups = groups };
    }
}
