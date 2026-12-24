using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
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

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "apps/all" => All(),
        "apps/twice" => Twice(),
        LeftoversPath => LeftoversPage(),
        "apps/dev" => Developers(),
        "apps/ai" => AiTools(),
        _ when path.StartsWith(One, StringComparison.Ordinal) => AppPage(path[One.Length..]),
        _ when path.StartsWith(Copies, StringComparison.Ordinal) => CopiesPage(path[Copies.Length..]),
        _ when path.StartsWith(Aside, StringComparison.Ordinal) => AsidePage(path[Aside.Length..]),
        _ when path.StartsWith(Manager, StringComparison.Ordinal) => ManagerPage(path[Manager.Length..]),
        _ when path.StartsWith(Server, StringComparison.Ordinal) => ServerPage(path[Server.Length..]),
        _ => null
    };

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private SoftwareInventory Inventory => _apps.Scan?.SoftwareInventory ?? new SoftwareInventory();

    /// <summary>Why this value of the scan is not certain, or null.</summary>
    private string? WhyUnknown(string fact) => _apps.Scan is null ? "The PC was not scanned yet." : _apps.Scan.Coverage.WhyUnknown(fact);

    private Page Hub()
    {
        var apps = _apps.Apps.Count(a => !a.IsPackage);
        List<Group> groups = [];
        if (!_search.IsEmpty)
        {
            groups.AddRange(Found());
        }
        else if (_apps.Scan is not null)
        {
            List<Row> notable = [.. Inventory.Overlaps.Where(o => o.IsConflict).Select(CopiesRow)];
            if (_apps.Leftovers.Found.Count > 0) notable.Add(new Row("left", $"Left by {_apps.Leftovers.From}") { Icon = PageIcon.Leftovers, Value = $"{_apps.Leftovers.Found.Count}", Path = LeftoversPath });
            if (_updates.Scan?.Updates.Uncovered.Count is > 0 and var uncovered) notable.Add(new Row("eye", "Apps that no source updates") { Icon = PageIcon.Look, Value = $"{uncovered}", Path = "updates/you" });
            groups.AddGroup("Worth a look", notable, Tone.Wait, most: 4);
            groups.Add(new Group(string.Empty,
            [
                new Row("all", TabNames.AllApps) { Icon = PageIcon.Apps, Value = $"{apps}", Path = "apps/all" },
                new Row("dev", TabNames.DeveloperTools) { Icon = PageIcon.Terminal, Value = PageParts.Count(_apps.Managers.Count(m => m.IsHere), "package manager"), Path = "apps/dev" },
                new Row("ai", TabNames.AiTools) { Icon = PageIcon.Assistant, Value = CountOr(Inventory.AiWorkspace.DetectedTools.Count, "SoftwareInventory.AiWorkspace"), Path = "apps/ai" }
            ]));
            groups.Add(new Group(string.Empty,
            [
                new Row("twice", TabNames.Duplicates) { Value = CountOr(Inventory.Overlaps.Count, "SoftwareInventory.Overlaps"), Path = "apps/twice" },
                new Row("aside", TabNames.Leftovers) { Value = _apps.Leftovers.SetAside.Count > 0 ? $"{_apps.Leftovers.SetAside.Count} moved aside" : "None", Path = LeftoversPath },
                new Row("lists", TabNames.SetupLists) { Path = AppGuide.PathTo("SaveListOfThisPc") }
            ]));
        }

        return new Page
        {
            Kind = PageKind.Hub, Title = _apps.Scan is null ? "Not looked yet" : PageParts.Count(apps, "app"), Search = _apps.Scan is null ? null : _search, Groups = groups,
            Lead = _shell.Lead(_apps.Scan is null ? "Scan the PC to see what is installed." : WhyUnknown("SoftwareInventory.Applications") is { } why ? $"The list may not be complete. {why}" : string.Empty),
            Buttons = _apps.Scan is null ? _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Rescan)) : _shell.Buttons()
        };
    }

    private string CountOr(int count, string fact) => count > 0 ? $"{count}" : WhyUnknown(fact) is null ? "None" : "Not fully checked";

    /// <summary>What was typed can be an app or a package.</summary>
    private List<Group> Found()
    {
        var found = _apps.Apps.Where(a => _search.Finds(a.App.Name, a.Id, a.App.Publisher)).ToList();
        List<Group> groups = [];
        groups.AddGroup("Apps", found.Where(a => !a.IsPackage).Select(RowOf), most: 12);
        groups.AddGroup("Developer packages", found.Where(a => a.IsPackage).Select(RowOf), most: 12);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", "No app has this name.")]));
        return groups;
    }

    private Page All()
    {
        var isChoosing = _isChoosing && _shell.Work() is null;
        var apps = _apps.Apps.Where(a => !a.IsPackage && _search.Finds(a.App.Name, a.Id, a.App.Publisher)).ToList();
        var most = _search.IsEmpty ? 8 : 0;
        List<Group> groups = [];
        if (isChoosing)
        {
            groups.AddGroup(string.Empty, apps.Where(_apps.CanUninstall).Select(TickOf), footer: "Several apps are removed one after the other. An app that is open is asked to close first.");
        }
        else
        {
            var waiting = apps.Where(a => ReadyFor(a) is not null).ToList();
            groups.AddGroup("Update ready", waiting.Select(RowOf), most: _search.IsEmpty ? 3 : 0, detail: $"{waiting.Count}");
            groups.AddGroup(waiting.Count > 0 ? "Other apps" : string.Empty, apps.Except(waiting).Select(RowOf), most: most, detail: waiting.Count > 0 ? $"{apps.Count - waiting.Count}" : string.Empty);
        }

        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", _search.IsEmpty ? "No app was found." : "No app has this name.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.AllApps, Lead = _shell.Lead(string.Empty), Search = _search, Groups = groups,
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

    private TickRow TickOf(InstalledApp app) => new(app.Key, app.App.Name, _chosen.Contains(app.Key), ticked =>
    {
        if (ticked) _chosen.Add(app.Key);
        else _chosen.Remove(app.Key);
        Tell();
    }) { Picture = PictureOf(app), Value = app.App.Version };

    /// <summary>The version that waits for this app, or null.</summary>
    private MaintenancePlanItem? ReadyFor(InstalledApp app) => _updates.Find(app.Key) is { } item && UpdatesViewModel.IsReady(item) ? item : null;

    private Row RowOf(InstalledApp app) => new(app.Key, app.App.Name)
    {
        Picture = PictureOf(app), Path = One + app.Key, Busy = _apps.Doing.GetValueOrDefault(app.Key, string.Empty),
        Value = ReadyFor(app) is { } waiting ? waiting.Update.AvailableVersion : app.App.Version
    };

    private Avalonia.Media.IImage PictureOf(InstalledApp app) => _pictures.For(app.App.Name, app.Id);

    private Page AppPage(string key)
    {
        if (_apps.Find(key) is not { } app) return PageParts.Gone("It is no longer installed", "The last scan did not find this app any more.");
        var waiting = ReadyFor(app);
        var offered = _updates.Find(key)?.Update.AvailableVersion;
        var isBusy = _apps.Doing.TryGetValue(key, out var doing) || _updates.Doing.TryGetValue(key, out doing);
        List<Row> facts = [PageParts.Fact("Version", app.App.Version.Length > 0 ? app.App.Version : "Unknown")];
        if (app.App.Publisher is { Length: > 0 } maker) facts.Add(PageParts.Fact("Maker", maker));
        facts.Add(PageParts.Fact("Comes from", SourceIdToDisplayNameConverter.Format(app.App.Source)));

        List<Row> more = [];
        if (app.App.InstallLocation is { Length: > 0 } folder && Directory.Exists(folder)) more.Add(_shell.Folder("folder", ButtonNames.OpenInstallFolder, folder));
        if (Inventory.Overlaps.Find(o => o.Installations.Exists(i => _apps.Find(i) == app)) is { } twice) more.Add(new Row("twice", TabNames.Duplicates) { Value = PageParts.Count(twice.Installations.Count, "copy", "copies"), Path = Copies + twice.CanonicalId });
        more.Add(PageParts.Fact("Name at its source", app.Id));

        return new Page
        {
            Kind = PageKind.One, Picture = PictureOf(app), Title = app.App.Name,
            Lead = isBusy ? $"{doing}…" : waiting is not null ? $"Version {waiting.Update.AvailableVersion} is ready." : string.Empty,
            Buttons = _shell.Buttons(
                waiting is null ? null : new PageButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key)),
                _apps.CanUninstall(app) ? new PageButton(ButtonNames.Uninstall, () => _apps.UninstallAsync(key), ButtonRole.Second) : null),
            Groups =
            [
                new Group(string.Empty, facts),
                new Group(string.Empty, [_updatesPages.RuleRow(app.App.Name, app.App.Source, app.Id, app.App.Version, offered)]) { Footer = "An app that stays at a version or never updates gets no security fixes either." },
                new Group("More", more)
            ]
        };
    }
}
