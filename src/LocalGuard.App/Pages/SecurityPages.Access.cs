using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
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
        var apps = StartApps.Where(a => _startSearch.Finds(a.Item.Name, StartNames.Of(a.Item.Name), a.Item.Publisher ?? string.Empty, a.Item.Command, a.Item.Location)).ToList();
        var services = Services.Where(s => _startSearch.Finds(s.Item.DisplayName, StartNames.Of(s.Item.DisplayName), s.Item.Publisher ?? string.Empty, s.Item.ImagePath)).ToList();
        var tasks = Tasks.Where(t => _startSearch.Finds(t.Item.TaskName, StartNames.Of(t.Item.TaskName), t.Item.Action, t.Item.Author)).ToList();
        List<Group> groups = [];
        groups.AddGroup("In an unusual place", apps.Where(a => a.Item.IsUnusual).Select(AppRow), Tone.Wait);
        apps.RemoveAll(a => a.Item.IsUnusual);
        if (_startSearch.IsEmpty)
        {
            var makers = MakersOf(apps.Where(a => !a.Item.IsSwitchedOff), services, tasks);
            groups.AddGroup(string.Empty, makers.Where(m => m.Name.Length > 0).Select(m => m.Count == 1 ? m.Rows.Single() : new Row(m.Name, m.Name)
            {
                Picture = _pictures.For(m.Name, m.Name), Value = Words.Count(m.Count, "program"), Tone = m.Rows.Any(r => r.Tone == Tone.Wait) ? Tone.Wait : Tone.Quiet, Path = StartMaker + m.Name
            }).OrderBy(r => r.Title, StringComparer.CurrentCultureIgnoreCase));
            groups.AddGroup("Maker unknown", makers.Where(m => m.Name.Length == 0).SelectMany(m => m.Rows), Tone.Unknown);
        }
        else
        {
            groups.AddGroup("Apps", apps.Where(a => !a.Item.IsSwitchedOff).Select(AppRow));
            groups.AddGroup("Services", services.Select(ServiceRow));
            groups.AddGroup("Planned tasks", tasks.Select(TaskRow));
        }

        groups.AddGroup("Switched off", apps.Where(a => a.Item.IsSwitchedOff).Select(AppRow));
        var all = StartingCount();
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [all > 0 ? new TextRow("nothing", "Nothing has this name.") : PageParts.Empty(_security.Scan, "SecurityPosture.StartupEntries", "Nothing from other companies starts by itself.")]));
        var unsigned = Now.StartupEntries.Count(a => a is { IsAuthenticodeSigned: false, IsSwitchedOff: false }) + Now.ThirdPartyServices.Count(s => s.IsAuthenticodeSigned == false) + Now.ScheduledTasks.Count(t => t.IsAuthenticodeSigned == false);
        return new Page
        {
            Kind = PageKind.Hub, Title = all > 0 ? $"{Words.Count(all, "program")} {(all == 1 ? "starts by itself" : "start by themselves")}" : TabNames.StartsWithWindows, Search = all > 0 ? _startSearch : null, Groups = groups,
            Lead = unsigned > 0 ? $"{unsigned} without a signature of the maker." : string.Empty
        };
    }

    /// <summary>What one company starts by itself.</summary>
    private sealed record Maker(string Name, List<Row> Apps, List<Row> Services, List<Row> Tasks)
    {
        public int Count => Apps.Count + Services.Count + Tasks.Count;
        public IEnumerable<Row> Rows => Apps.Concat(Services).Concat(Tasks);
    }

    private List<Maker> MakersOf(IEnumerable<(string Key, StartupEntry Item)> apps, IEnumerable<(string Key, ServiceSecurityEntry Item)> services, IEnumerable<(string Key, ScheduledTaskEntry Item)> tasks) =>
    [
        .. apps.Select(a => (Maker: StartNames.MakerOf(a.Item.Publisher), Kind: 0, Row: AppRow(a)))
            .Concat(services.Select(s => (Maker: StartNames.MakerOf(s.Item.Publisher), Kind: 1, Row: ServiceRow(s))))
            .Concat(tasks.Select(t => (Maker: StartNames.MakerOf(t.Item.Publisher), Kind: 2, Row: TaskRow(t))))
            .GroupBy(e => e.Maker, StringComparer.OrdinalIgnoreCase)
            .Select(g => new Maker(g.Key, [.. g.Where(e => e.Kind == 0).Select(e => e.Row)], [.. g.Where(e => e.Kind == 1).Select(e => e.Row)], [.. g.Where(e => e.Kind == 2).Select(e => e.Row)]))
    ];

    private Page StartMakerPage(string name)
    {
        if (MakersOf(StartApps.Where(a => a.Item is { IsUnusual: false, IsSwitchedOff: false }), Services, Tasks).Find(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is not { } maker) return PageParts.Gone("It is no longer there");
        List<Group> groups = [];
        groups.AddGroup("Apps", maker.Apps);
        groups.AddGroup("Services", maker.Services);
        groups.AddGroup("Planned tasks", maker.Tasks);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Startup, Title = maker.Name, Groups = groups };
    }

    /// <summary>Everything that starts by itself. What the user switched off in the Task Manager does not.</summary>
    private int StartingCount() => Now.StartupEntries.Count(a => !a.IsSwitchedOff) + Now.ThirdPartyServices.Count + Now.ScheduledTasks.Count;

    private Row AppRow((string Key, StartupEntry Item) app) => new(app.Key, StartNames.Of(app.Item.Name)) { Picture = _pictures.For(app.Item.Name, app.Item.Name), Value = Signed(app.Item.IsAuthenticodeSigned), Tone = SignedTone(app.Item.IsAuthenticodeSigned), Path = StartApp + app.Key };

    private Row ServiceRow((string Key, ServiceSecurityEntry Item) service) => new(service.Key, StartNames.Of(service.Item.DisplayName)) { Picture = _pictures.For(service.Item.DisplayName, service.Item.ServiceName), Value = Signed(service.Item.IsAuthenticodeSigned), Tone = SignedTone(service.Item.IsAuthenticodeSigned), Path = Service + service.Key };

    private Row TaskRow((string Key, ScheduledTaskEntry Item) task) => new(task.Key, StartNames.Of(task.Item.TaskName)) { Picture = _pictures.For(task.Item.TaskName, task.Item.TaskName), Value = Signed(task.Item.IsAuthenticodeSigned), Tone = SignedTone(task.Item.IsAuthenticodeSigned), Path = PlannedTask + task.Key };

    private Row FolderOf(string command) => new("folder", ButtonNames.OpenInstallFolder) { Outside = () => _security.OpenFolderOf(command) };

    private PageButton OpenWindows(WindowsPage page) => new(ButtonNames.OpenInWindows, () => _shell.OpenWindows(page));

    private Page StartAppPage(StartupEntry app)
    {
        List<Group> groups = [];
        if (app.IsUnusual) groups.Add(new Group("Unusual place", [new TextRow("why", app.WhyUnusual)]) { Sign = Tone.Wait });
        groups.Add(new Group(string.Empty, [PageParts.Fact("Now", app.IsSwitchedOff ? "Switched off" : "Starts with Windows"), PageParts.Fact("Made by", app.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(app.IsAuthenticodeSigned), SignedTone(app.IsAuthenticodeSigned)), PageParts.Fact("Starts from", app.Location), FolderOf(app.Command)]));
        List<Row> technical = [new TextRow("name", $"Its name in Windows: {app.Name}"), new TextRow("command", app.Command)];
        if (app.ResolvedTargetPath is { Length: > 0 } file && !app.Command.Contains(file, StringComparison.OrdinalIgnoreCase)) technical.Add(new TextRow("file", $"Starts {file}"));
        groups.AddTechnical(_shell, technical);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(app.Name, app.Name), Icon = PageIcon.Startup, Title = StartNames.Of(app.Name), Lead = string.Empty, Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.StartupApps)) };
    }

    private Page ServicePage(ServiceSecurityEntry service)
    {
        List<Group> groups = [new Group(string.Empty, [PageParts.Fact("Made by", service.Publisher is { Length: > 0 } maker ? maker : NotKnown), PageParts.Fact("Signature", Signed(service.IsAuthenticodeSigned), SignedTone(service.IsAuthenticodeSigned)), PageParts.Fact("Starts", service.StartType == "Auto" ? "With Windows" : service.StartType), FolderOf(service.ImagePath)]), ToSwitchOff($"Find {service.DisplayName}, open it and set the startup type to Disabled.")];
        groups.AddTechnical(_shell, [new TextRow("name", $"Name of the service: {service.ServiceName}"), new TextRow("file", service.ImagePath)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(service.DisplayName, service.ServiceName), Icon = PageIcon.Startup, Title = StartNames.Of(service.DisplayName), Lead = string.Empty, Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.Services)) };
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
            ToSwitchOff($"Find {task.TaskName}{(task.Path.Trim('\\').Split('\\') is { Length: > 1 } folders ? $" in the folder {string.Join(" → ", folders[..^1])}" : string.Empty)}, right-click it and choose Disable.")
        ];
        groups.AddTechnical(_shell, [new TextRow("action", task.Action)]);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(task.TaskName, task.TaskName), Icon = PageIcon.Time, Title = StartNames.Of(task.TaskName), Lead = string.Empty, Groups = groups, Buttons = _shell.Buttons(OpenWindows(WindowsPages.TaskScheduler)) };
    }

    // ---- browser add-ons and driver files

    private Page AddOns()
    {
        var all = BrowserAddOns.OrderBy(e => e.Item.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        List<Group> groups = [];
        groups.AddGroup("Not from a store", all.Where(e => e.Item.IsOutsideStore).Select(AddOnRow), Tone.Wait);
        foreach (var browser in all.Where(e => !e.Item.IsOutsideStore).GroupBy(e => e.Item.Browser, StringComparer.OrdinalIgnoreCase)) groups.AddGroup(browser.Key, browser.Select(AddOnRow));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_security.Scan, "SecurityPosture.BrowserExtensions", "No browser has one.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "browser add-on") : TabNames.BrowserAddOns, Groups = groups };
    }

    private Row AddOnRow((string Key, BrowserExtension Item) addOn)
    {
        var state = addOn.Item.IsOn switch { true => "On", false => "Off", null => NotKnown };
        var isInSeveralProfiles = Now.BrowserExtensions.Count(e => e.Id == addOn.Item.Id && e.Browser == addOn.Item.Browser) > 1;
        return new Row(addOn.Key, addOn.Item.Name) { Value = isInSeveralProfiles ? $"{addOn.Item.Profile}, {state}" : state, Path = AddOn + addOn.Key };
    }

    private Page AddOnPage(BrowserExtension addOn)
    {
        List<Group> groups =
        [
            new Group(string.Empty, [PageParts.Fact("Browser", addOn.Browser), PageParts.Fact("Profile", addOn.Profile.Length > 0 ? addOn.Profile : NotKnown), PageParts.Fact("Version", addOn.Version.Length > 0 ? addOn.Version : NotKnown), PageParts.Fact("Now", Capital(addOn.DescribeState()))])
        ];
        if (addOn.Abilities.Count > 0) groups.Insert(0, new Group("It may", addOn.Abilities.Select((a, i) => new TextRow($"{i}", Capital(a)))));
        groups.Add(new Group("To remove it", [new TextRow("remove", $"In the menu of {addOn.Browser}, choose Extensions.")]));
        groups.AddTechnical(_shell, [new TextRow("id", addOn.Id)]);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Web, Title = addOn.Name, Lead = $"{Capital(addOn.DescribeOrigin())}.", Groups = groups };
    }

    private static string Capital(string text) => text.Length == 0 ? text : char.ToUpperInvariant(text[0]) + text[1..];

    private Page DriverFiles()
    {
        var all = AllDriverFiles;
        var found = all.Where(d => _driverSearch.Finds(d.Item.Path)).OrderBy(d => Path.GetFileName(d.Item.Path), StringComparer.OrdinalIgnoreCase).ToList();
        List<Group> groups = [];
        groups.AddGroup("Running", found.Where(d => d.Item.IsRunning).Select(DriverFileRow), detail: $"{found.Count(d => d.Item.IsRunning)}");
        groups.AddGroup("Not running", found.Where(d => !d.Item.IsRunning).Select(DriverFileRow), detail: $"{found.Count(d => !d.Item.IsRunning)}");
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [all.Count > 0 ? new TextRow("nothing", "No driver file has this name.") : PageParts.Empty(_security.Scan, "SecurityPosture.KernelDrivers", "Windows lists none.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "driver file") : TabNames.DriverFiles, Search = all.Count > 0 ? _driverSearch : null, Groups = groups };
    }

    private static Row DriverFileRow((string Key, KernelDriverFile Item) driver) => new(driver.Key, Path.GetFileName(driver.Item.Path)) { Path = DriverFile + driver.Key };

    private Page DriverFilePage(KernelDriverFile driver)
    {
        List<Group> groups = [new Group("Where it is", [new TextRow("path", driver.Path), FolderOf(driver.Path)])];
        groups.AddTechnical(_shell, [new TextRow("hash", driver.ShortHash.Length > 0 ? $"Fingerprint: {driver.ShortHash}" : "Its fingerprint could not be read, so it was not compared.")]);
        return new Page { Kind = PageKind.One, Icon = PageIcon.Chip, Title = Path.GetFileName(driver.Path), Lead = driver.IsRunning ? "Running now." : "Not running.", Groups = groups };
    }
}
