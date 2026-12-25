using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Planning;

namespace LocalGuard.App.Pages;

/// <summary>Apps: what is installed, what is there twice, what was left behind, and the tools of developers.</summary>
public sealed partial class AppsPages : IPageSource
{
    public const string Root = "apps";
    public const string LeftoversPath = "apps/left";
    private const string One = "apps/app/";
    private const string Copies = "apps/copies/";
    private const string Aside = "apps/aside/";
    private const string Manager = "apps/from/";
    private const string Server = "apps/server/";
    private const string Parts = "Parts that apps need";

    private readonly AppsViewModel _apps;
    private readonly UpdatesViewModel _updates;
    private readonly UpdatesPages _updatesPages;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly SearchField _search;
    private readonly HashSet<string> _chosen = new(StringComparer.OrdinalIgnoreCase);
    private bool _isChoosing;

    public AppsPages(AppsViewModel apps, UpdatesViewModel updates, UpdatesPages updatesPages, AppPictures pictures, Shell shell)
    {
        (_apps, _updates, _updatesPages, _pictures, _shell) = (apps, updates, updatesPages, pictures, shell);
        _search = new SearchField("Search apps", Tell);
        apps.Changed += (_, _) => Tell();
        updates.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    /// <summary>The page of the installed app with this name, or null.</summary>
    public static string? PathOf(string name, SoftwareInventory? inventory) =>
        inventory?.Applications.Find(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) is not { } entry ? null
        : SameApp.Of(entry, inventory.Applications) is var app ? $"{One}{app.Source}:{(string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId)}" : null;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "apps/all" => All(),
        "apps/twice" => Twice(),
        "apps/alone" => _updatesPages.Alone(),
        LeftoversPath => LeftoversPage(),
        "apps/dev" => Developers(),
        "apps/ai" => AiTools(),
        _ when path.StartsWith(One, StringComparison.Ordinal) => AppPage(path[One.Length..]),
        _ when path.StartsWith(Copies, StringComparison.Ordinal) => CopiesPage(path[Copies.Length..]),
        _ when path.StartsWith(Aside, StringComparison.Ordinal) => AsidePage(path[Aside.Length..]),
        _ when path.StartsWith(Manager, StringComparison.Ordinal) => ManagerPage(path[Manager.Length..]),
        _ when path.StartsWith(Server, StringComparison.Ordinal) => Servers.PageOf(path[Server.Length..], ServerPage),
        _ => null
    };

    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates) =>
        Inventory.Overlaps.Find(o => DiagnosticRuleEngine.RuleIdOf(o) == problem) is { } twice ? CopiesPage(twice.CanonicalId).Only("Copies") : null;

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private SoftwareInventory Inventory => _apps.Scan?.SoftwareInventory ?? new SoftwareInventory();

    /// <summary>Why this value of the scan is not certain, or null.</summary>
    private string? WhyUnknown(string fact) => _apps.Scan is null ? "The PC was not scanned yet." : _apps.Scan.Coverage.WhyUnknown(fact);

    private Page Hub()
    {
        var apps = _apps.Apps.Count(a => a.IsApp);
        List<Group> groups = [];
        if (!_search.IsEmpty)
        {
            groups.AddRange(Found());
        }
        else if (_apps.Scan is not null)
        {
            List<Row> notable = [.. Inventory.Overlaps.Where(o => o.IsConflict).Select(CopiesRow)];
            if (_apps.Leftovers.Found.Count > 0) notable.Add(new Row("left", $"Left by {_apps.Leftovers.From}") { Icon = PageIcon.Leftovers, Value = Words.Count(_apps.Leftovers.Found.Count, "leftover"), Path = LeftoversPath });
            groups.AddGroup("Worth a look", notable, Tone.Wait);
            groups.Add(new Group(string.Empty,
            [
                new Row("all", TabNames.AllApps) { Icon = PageIcon.Apps, Value = $"{apps}", Path = "apps/all" },
                new Row("dev", TabNames.DeveloperTools) { Icon = PageIcon.Terminal, Value = _apps.Managers.Count(m => m.IsHere) is > 0 and var managers ? Words.Count(managers, "package manager") : "None", Path = "apps/dev" },
                new Row("ai", TabNames.AiTools) { Icon = PageIcon.Assistant, Value = CountOr(Inventory.AiWorkspace.DetectedTools.Count, "SoftwareInventory.AiWorkspace"), Path = "apps/ai" }
            ]));
            List<Row> more =
            [
                new Row("twice", TabNames.Duplicates) { Icon = PageIcon.Twice, Value = CountOr(Inventory.Overlaps.Count, "SoftwareInventory.Overlaps"), Path = "apps/twice" },
                new Row("aside", TabNames.Leftovers) { Icon = PageIcon.Leftovers, Value = _apps.Leftovers.SetAside.Count > 0 ? $"{_apps.Leftovers.SetAside.Count} moved aside" : "None", Path = LeftoversPath },
                new Row("lists", TabNames.SetupLists) { Icon = PageIcon.List, Path = AppGuide.PathTo("SaveListOfThisPc") }
            ];
            if (_updatesPages.AloneCount is > 0 and var alone) more.Insert(0, new Row("eye", TabNames.NoSource) { Icon = PageIcon.Look, Value = Words.Count(alone, "app"), Path = "apps/alone" });
            groups.Add(new Group(string.Empty, more));
        }

        return new Page
        {
            Kind = PageKind.Hub, Title = _apps.Scan is null ? "Not looked yet" : Words.Count(apps, "app"), Search = _apps.Scan is null ? null : _search, Groups = groups,
            Lead = _apps.Scan is null ? string.Empty : WhyUnknown("SoftwareInventory.Applications") is { } why ? $"The list may not be complete. {why}" : string.Empty,
            Buttons = _apps.Scan is null ? _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Scan)) : _shell.Buttons()
        };
    }

    private string CountOr(int count, string fact) => count > 0 ? $"{count}" : WhyUnknown(fact) is null ? "None" : "Not fully checked";

    /// <summary>What was typed can be an app or a package.</summary>
    private List<Group> Found()
    {
        var found = _apps.Apps.Where(a => _search.Finds(a.Name, a.Id, a.App.Publisher)).ToList();
        List<Group> groups = [];
        groups.AddGroup("Apps", found.Where(a => a.IsApp).Select(RowOf));
        groups.AddGroup("Developer packages", found.Where(a => a.IsPackage && !a.IsPart).Select(RowOf));
        groups.AddGroup(Parts, found.Where(a => a.IsPart).Select(RowOf));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", "No app has this name.")]));
        return groups;
    }

    private Page All()
    {
        var isChoosing = _isChoosing && _shell.Work() is null;
        var apps = _apps.Apps.Where(a => a.IsApp && _search.Finds(a.Name, a.Id, a.App.Publisher)).ToList();
        List<Group> groups = [];
        if (isChoosing)
        {
            groups.AddGroup(string.Empty, apps.Where(_apps.CanUninstall).Select(TickOf));
        }
        else
        {
            var waiting = apps.Where(a => ReadyFor(a) is not null).ToList();
            groups.AddGroup("Update ready", waiting.Select(RowOf), detail: $"{waiting.Count}");
            foreach (var source in apps.Except(waiting).GroupBy(a => SourceNames.Title(a.App.Source), StringComparer.Ordinal).OrderByDescending(s => s.Count()).ThenBy(s => s.Key, StringComparer.Ordinal))
            {
                groups.AddGroup(source.Key, source.Select(RowOf), detail: $"{source.Count()}");
            }

            var parts = _apps.Apps.Where(a => a.IsPart && _search.Finds(a.Name, a.Id, a.App.Publisher)).ToList();
            groups.AddGroup(Parts, parts.Select(RowOf), detail: $"{parts.Count}");
        }

        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", _search.IsEmpty ? "No app was found." : "No app has this name.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.AllApps, Lead = string.Empty, Search = _search, Groups = groups,
            Buttons = isChoosing
                ? _shell.Buttons(new PageButton("Cancel", () => Choose(false), ButtonRole.Second), _chosen.Count > 0 ? new PageButton($"{ButtonNames.UninstallTicked} ({_chosen.Count})", UninstallChosenAsync, ButtonRole.Danger) : null)
                : _shell.Buttons(_apps.Apps.Count > 0 ? new PageButton(ButtonNames.Select, () => Choose(true), ButtonRole.Second) : null)
        };
    }

    private void Choose(bool on)
    {
        _chosen.Clear();
        _isChoosing = on;
        Tell();
    }

    private async Task UninstallChosenAsync()
    {
        List<string> keys = [.. _chosen];
        Choose(false);
        await _apps.UninstallManyAsync(keys);
    }

    private TickRow TickOf(InstalledApp app) => new(app.Key, app.Name, _chosen.Contains(app.Key), ticked =>
    {
        if (ticked) _chosen.Add(app.Key);
        else _chosen.Remove(app.Key);
        Tell();
    }) { Picture = PictureOf(app), Value = app.App.Version };

    /// <summary>The version that waits for this app, or null.</summary>
    private MaintenancePlanItem? ReadyFor(InstalledApp app) => _updates.Find(app.Key) is { } item && UpdatesViewModel.IsReady(item) ? item : null;

    private Row RowOf(InstalledApp app) => new(app.Key, app.Name)
    {
        Picture = PictureOf(app), Path = One + app.Key, Busy = _apps.Doing.GetValueOrDefault(app.Key, string.Empty),
        Value = ReadyFor(app) is { } waiting ? $"{app.App.Version} → {waiting.Update.AvailableVersion}" : app.App.Version,
        Button = ReadyFor(app) is null ? null : _shell.RowButton(ButtonNames.Update, () => _updates.UpdateOneAsync(app.Key))
    };

    public IEnumerable<Thing> Things => _apps.Apps.Select(a => new Thing(a.Name, "App", One + a.Key, PageIcon.Apps, () => PictureOf(a)));

    private Avalonia.Media.IImage PictureOf(InstalledApp app) => _pictures.For(app.Name, app.Id);

    private Page AppPage(string key)
    {
        if (_apps.Find(key) is not { } app) return PageParts.Gone("It is no longer installed");
        var waiting = ReadyFor(app);
        var offered = _updates.Find(key)?.Update.AvailableVersion;
        var isBusy = _apps.Doing.TryGetValue(key, out var doing) || _updates.Doing.TryGetValue(key, out doing);
        List<Row> facts = [PageParts.Fact("Version", app.App.Version.Length > 0 ? app.App.Version : "Unknown")];
        if (app.App.Publisher is { Length: > 0 } maker) facts.Add(PageParts.Fact("Maker", maker));
        facts.Add(PageParts.Fact("Comes from", SourceNames.Title(app.App.Source)));
        var alone = _updates.Scan?.Updates.Uncovered.Find(u => u.Name == app.App.Name && u.Version == app.App.Version);
        if (alone is not null) facts.Add(PageParts.Fact("Updates", alone.Reason switch { UncoveredReason.NewerExists => $"{alone.OfferedVersion} exists", UncoveredReason.UpToDate => "Up to date", UncoveredReason.VersionUnreadable => $"{alone.OfferedVersion} is the newest known", UncoveredReason.CouldNotSearch => "The search failed", _ => "Not watched" }, alone.Reason == UncoveredReason.NewerExists ? Tone.Wait : Tone.Quiet));

        List<Row> more = [];
        if (Inventory.Overlaps.Find(o => o.Installations.Exists(i => _apps.Find(i) == app)) is { } twice) more.Add(new Row("twice", TabNames.Duplicates) { Value = Words.Count(twice.Installations.Count, "copy", "copies"), Path = Copies + twice.CanonicalId });
        List<Group> groups = [new Group(string.Empty, facts)];
        if (alone is null) groups.Add(new Group(string.Empty, [_updatesPages.RuleRow(app.Name, app.App.Source, app.Id, offered)])); // what LocalGuard cannot update has no rule to choose
        groups.AddGroup(string.Empty, more);
        if (app.App.InstallLocation is { Length: > 0 } folder && Directory.Exists(folder)) groups.Add(new Group(string.Empty, [_shell.Folder("folder", ButtonNames.OpenInstallFolder, folder)]));
        groups.AddTechnical(_shell, [PageParts.Fact("Name at its source", app.Id)]);

        return new Page
        {
            Kind = PageKind.One, Picture = PictureOf(app), Title = app.Name,
            Lead = isBusy ? $"{doing}…" : string.Empty,
            Buttons = _shell.Buttons(
                waiting is null ? null : new PageButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key)),
                _apps.CanUninstall(app) ? new PageButton(ButtonNames.Uninstall, () => _apps.UninstallAsync(key), ButtonRole.Second) : null),
            Groups = groups
        };
    }
}
