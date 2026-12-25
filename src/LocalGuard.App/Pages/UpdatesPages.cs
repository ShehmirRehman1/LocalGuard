using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <summary>Updates: what is waiting, what is held back and why, and how updates are installed.</summary>
public sealed partial class UpdatesPages : IPageSource
{
    public const string Root = "updates";
    private const string One = "updates/app/";
    private const string Result = "updates/result/";
    private const string Crash = "updates/crash/";
    private const string Held = "updates/held/";
    private const string Maker = "updates/maker/";

    private readonly UpdatesViewModel _updates;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly HashSet<string> _chosen = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The group in which updates are being ticked, or null.</summary>
    private string? _choosing;

    public UpdatesPages(UpdatesViewModel updates, AppPictures pictures, Shell shell)
    {
        (_updates, _pictures, _shell) = (updates, pictures, shell);
        updates.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    /// <summary>The page of one waiting update.</summary>
    public static string PathOf(PendingUpdateItem update) => One + UpdatesViewModel.KeyOf(update);

    public Page? Build(string path)
    {
        return path switch
        {
            Root => Hub(),
            _ when path.StartsWith(One, StringComparison.Ordinal) => AppPage(path[One.Length..]),
            _ when path.StartsWith(Result, StringComparison.Ordinal) => Results.PageOf(path[Result.Length..], ResultPage),
            _ when path.StartsWith(Crash, StringComparison.Ordinal) => Crashing.PageOf(path[Crash.Length..], CrashPage),
            _ when path.StartsWith(Held, StringComparison.Ordinal) => HeldPage(path[Held.Length..]),
            _ when path.StartsWith(Maker, StringComparison.Ordinal) => MakerPage(path[Maker.Length..]),
            _ when path.StartsWith(Root + "/", StringComparison.Ordinal) => GroupPage(path[(Root.Length + 1)..]),
            _ => null
        };
    }

    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates)
    {
        var unwatched = Unwatched();
        List<Group> groups = [];
        switch (problem)
        {
            case "updates.by-hand": groups.AddGroup(string.Empty, unwatched.Where(a => a.Reason == UncoveredReason.NewerExists).Select(UncoveredRow)); break;
            case "updates.unwatched": groups.AddGroup(string.Empty, unwatched.Where(a => a.Reason is not (UncoveredReason.UpToDate or UncoveredReason.NewerExists)).Select(UncoveredRow)); break;
            case "diagnostics.process.locks":
                groups.AddGroup("Open now", TodoThings.Of(new DiagnosticFinding { RuleId = problem }, _updates.Scan!).Select((t, i) => new Row($"{i}", t.Name) { Picture = _pictures.For(t.Name, t.Name) }));
                groups.Add(new Group(string.Empty, [UpdateSettingsPages.CloseAppsSwitch(_updates)]));
                break;
            default:
                if (updates.Count < 2) return null; // one update is said in full by the problem itself
                var wanted = updates.Select(UpdatesViewModel.KeyOf).ToHashSet(StringComparer.OrdinalIgnoreCase);
                groups.AddGroup(string.Empty, _updates.Plan.Items.Where(i => wanted.Contains(UpdatesViewModel.KeyOf(i.Update))).Select(RowOf));
                break;
        }

        return new Page { Kind = PageKind.One, Title = string.Empty, Groups = groups };
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private Page Hub()
    {
        if (_shell.Work()?.Progress is { } progress) return new Page { Kind = PageKind.Hub, Title = "Looking for updates", Groups = PageParts.GroupsOf(progress) };
        var ready = _updates.Ready();
        var urgent = ready.Where(IsUrgent).ToList();
        List<Group> groups = [];
        if (WithoutAnswer.Count > 1) groups.AddGroup("No answer", WithoutAnswer.Select(s => new Row($"none:{s}", s)), Tone.Unknown);
        groups.AddGroup("Last updates", Results.Select(ResultRow), footer: _updates.LastSummary);
        groups.AddGroup("Crash since their update", Crashing.Select(c => new Row($"crash {c.Key}", c.Item.Name) { Picture = _pictures.For(c.Item.Name, null), Value = $"{Words.Count(c.Item.Crashes, "crash", "crashes")}", Path = Crash + c.Key }), Tone.Bad);
        groups.AddGroup("Fix now", urgent.Select(RowOf), Tone.Bad);
        var waiting = Sources().Where(g => In(g).Exists(i => UpdatesViewModel.IsReady(i) && !IsUrgent(i))).ToList();
        groups.AddGroup("Can wait", waiting.Select(GroupRow), Tone.Later);
        groups.AddGroup(string.Empty, Sources().Except(waiting).Select(GroupRow));
        AddWhatNeedsThePerson(groups);

        return new Page
        {
            Kind = PageKind.Hub, Title = Title(ready.Count), Lead = Lead(ready), Groups = groups,
            Buttons = !_updates.HasLookedOnline ? _shell.Buttons(new PageButton(ButtonNames.LookForUpdates, _shell.LookOnline))
                : _shell.Buttons(new PageButton(ButtonNames.LookAgain, _shell.LookOnline, ButtonRole.Second), ready.Count > 0 ? new PageButton(ButtonNames.UpdateAll, _updates.UpdateAllAsync) : null)
        };
    }

    private List<(string Key, UpdateTrouble Item)> Crashing => (_updates.Scan?.Updates.CrashingSinceUpdate ?? []).Keyed(c => $"{c.Source}:{c.Name}");

    private List<(string Key, BatchExecutionItem Item)> Results => _updates.LastResults.Keyed(r => $"{r.Source}:{r.Id}");

    private List<string> WithoutAnswer => _updates.HasLookedOnline ? _updates.Scan!.Updates.FailedChecks : [];

    private string Title(int ready) => ready > 0 ? Words.Count(ready, "update")
        : !_updates.HasLookedOnline ? "Not looked yet"
        : WithoutAnswer.Count > 0 || NeedsYouCount > 0 ? "Nothing to install" : "Everything is up to date";

    private string Lead(IReadOnlyList<MaintenancePlanItem> ready)
    {
        if (!_updates.HasLookedOnline) return ready.Count > 0 ? "From an earlier look. The last scan did not use the internet." : string.Empty;
        List<string> parts = [];
        if (ready.Count(i => _updates.HoleOf(i.Update) is not null) is > 0 and var holes) parts.Add(holes == 1 ? "1 closes a security hole." : $"{holes} close security holes.");
        if (_updates.Plan.Items.Count - ready.Count is > 0 and var held) parts.Add($"{held} more {(held == 1 ? "is" : "are")} held back.");
        if (WithoutAnswer.Count > 0) parts.Add($"No answer from {(WithoutAnswer.Count == 1 ? WithoutAnswer[0] : Words.Count(WithoutAnswer.Count, "source"))}.");
        return string.Join(" ", parts);
    }

    private bool IsUrgent(MaintenancePlanItem item) => _updates.HoleOf(item.Update) is { } hole && TodoList.UrgencyOf(hole) == TodoUrgency.FixNow;

    private List<MaintenancePlanItem> In(UpdateGroup group) => [.. _updates.Plan.Items.Where(i => UpdateGroup.Of(i.Update) == group)];

    /// <summary>The sources that have something. Windows is always there, because its page can also ask Windows itself.</summary>
    private IEnumerable<UpdateGroup> Sources() => _updates.Plan.Items.Select(i => UpdateGroup.Of(i.Update)).Append(UpdateGroup.Windows).Distinct().OrderBy(g => g.Name, StringComparer.CurrentCultureIgnoreCase);

    /// <summary>No update in the list only means "up to date" when Windows answered.</summary>
    private string NothingFor(UpdateGroup group) =>
        !_updates.HasLookedOnline ? "Not looked yet" : group == UpdateGroup.Windows && WithoutAnswer.Contains("Windows Update", StringComparer.Ordinal) ? "No answer" : In(group).Count > 0 ? "Nothing to install" : "Up to date";

    private Row GroupRow(UpdateGroup group)
    {
        var all = In(group);
        var ready = all.Count(UpdatesViewModel.IsReady);
        return new Row(group.Key, group.Name)
        {
            Icon = IconOf(group), Path = $"{Root}/{group.Key}",
            Value = ready > 0 ? $"{ready}" : all.Count > 0 ? group == UpdateGroup.Drivers ? $"{all.Count} optional" : $"{all.Count} held back" : NothingFor(group)
        };
    }

    private static PageIcon IconOf(UpdateGroup group) => group.Key switch
    {
        "windows" => PageIcon.Windows,
        "drivers" => PageIcon.Chip,
        "microsoftstore" => PageIcon.Store,
        "winget" => PageIcon.Apps,
        "chocolatey" or "scoop" or "homebrew" or "flatpak" or "snap" => PageIcon.Archive,
        "vscode" => PageIcon.Puzzle,
        _ => PageIcon.Terminal
    };

    private Page GroupPage(string key)
    {
        if (Sources().Append(UpdateGroup.Drivers).FirstOrDefault(g => g.Key == key) is not { } group) return PageParts.Gone("Nothing waits any more");
        var all = In(group);
        var ready = all.Where(UpdatesViewModel.IsReady).ToList();
        var optional = all.Where(i => i.Disposition == PlanItemDisposition.OptionalDriver).ToList();
        var isChoosing = _choosing == group.Key && _shell.Work() is null;
        List<MaintenancePlanItem> choosable = [.. ready, .. optional];

        List<Group> groups = [];
        groups.AddGroup(string.Empty, isChoosing ? choosable.Select(TickOf) : ready.Select(RowOf));
        if (!isChoosing)
        {
            groups.AddGroup("Optional", optional.Select(RowOf));
            groups.AddGroup("Held back", HeldIn(group).GroupBy(WhyHeld, StringComparer.Ordinal).Select(why => new Row(why.Key, why.Key) { Value = Words.Count(why.Count(), "update"), Path = $"{Held}{group.Key}/{why.Key}" }));
            if (group == UpdateGroup.Windows) groups.Add(WindowsItself(isDone: NothingFor(group) == "Up to date"));
        }

        return new Page
        {
            Kind = PageKind.Hub, Title = group.Name, Groups = groups,
            Lead = ready.Count > 0 ? Words.Count(ready.Count, "update") : NothingFor(group),
            Buttons = isChoosing
                ? _shell.Buttons(new PageButton("Cancel", () => Choose(null), ButtonRole.Second), _chosen.Count > 0 ? new PageButton($"{ButtonNames.UpdateSelected} ({_chosen.Count})", UpdateChosenAsync) : null)
                : _shell.Buttons(choosable.Count > 1 ? new PageButton(ButtonNames.Select, () => Choose(group.Key), ButtonRole.Second) : null,
                    ready.Count > 1 ? new PageButton(ButtonNames.UpdateAll, () => _updates.UpdateAsync([.. ready.Select(i => UpdatesViewModel.KeyOf(i.Update))])) : null)
        };
    }

    private Group WindowsItself(bool isDone) => new("Windows itself",
    [
        new Row("all", "All Windows updates") { Icon = PageIcon.Windows, Value = isDone ? "Up to date" : string.Empty, Button = isDone ? null : _shell.RowButton(ButtonNames.InstallWindowsUpdates, _updates.InstallWindowsUpdatesAsync) },
        .. HasLinux ? [new Row("linux", "Linux part of Windows") { Icon = PageIcon.Terminal, Button = _shell.RowButton(ButtonNames.UpdateWslKernel, _updates.UpdateLinuxPartAsync) }] : Array.Empty<Row>()
    ]);

    /// <summary>Also true when it could not be checked.</summary>
    private bool HasLinux => _updates.Scan is not { } scan || scan.SoftwareInventory.WslDistros.Count > 0 || scan.Coverage.WhyUnknown("SoftwareInventory.WslDistros") is not null;

    private void Choose(string? group)
    {
        _chosen.Clear();
        _choosing = group;
        Tell();
    }

    private async Task UpdateChosenAsync()
    {
        List<string> keys = [.. _chosen];
        Choose(null);
        await _updates.UpdateAsync(keys);
    }

    private TickRow TickOf(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new TickRow(key, item.Update.Name, _chosen.Contains(key), ticked =>
        {
            if (ticked) _chosen.Add(key);
            else _chosen.Remove(key);
            Tell();
        }) { Picture = PictureOf(item.Update), Value = ChangeOf(item.Update) };
    }

    private static string ChangeOf(PendingUpdateItem update) => $"{update.CurrentVersion} → {update.AvailableVersion}";

    private Row RowOf(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, item.Update.Name)
        {
            Picture = PictureOf(item.Update), Value = ChangeOf(item.Update), Path = One + key,
            Busy = _updates.Doing.GetValueOrDefault(key, string.Empty), Button = _shell.RowButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key))
        };
    }

    private Row HeldRow(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, item.Update.Name) { Picture = PictureOf(item.Update), Value = ChangeOf(item.Update), Path = One + key };
    }

    private Avalonia.Media.IImage? PictureOf(PendingUpdateItem update) => _pictures.For(update.Name, update.Id);

    /// <summary>What waits in the list of a source. What failed or needs a new install is on the first page.</summary>
    private IEnumerable<MaintenancePlanItem> HeldIn(UpdateGroup group) => In(group).Where(i => !UpdatesViewModel.IsReady(i) && i.Disposition != PlanItemDisposition.OptionalDriver).Except(Stuck());

    /// <param name="place">The source and the reason, such as "winget/Brand new".</param>
    private Page HeldPage(string place)
    {
        var (key, why) = (place[..place.IndexOf('/', StringComparison.Ordinal)], place[(place.IndexOf('/', StringComparison.Ordinal) + 1)..]);
        var held = Sources().Where(g => g.Key == key).SelectMany(HeldIn).Where(i => WhyHeld(i) == why).ToList();
        return held.Count == 0 ? PageParts.Gone("Nothing waits any more") : new Page { Kind = PageKind.One, Icon = PageIcon.Time, Title = why, Groups = [new Group(string.Empty, [.. held.Select(HeldRow)])] };
    }

    /// <summary>The page of the update says it in full.</summary>
    private string WhyHeld(MaintenancePlanItem item) => item.Disposition switch
    {
        PlanItemDisposition.DeferredByLock => "Open right now",
        PlanItemDisposition.SkippedOverlap => "Another source updates them",
        PlanItemDisposition.ExcludedByUser => "You chose never",
        PlanItemDisposition.WaitingForAge => "Just came out, so they wait some days",
        PlanItemDisposition.UnknownVersion => "Installed version unknown",
        _ => _updates.RuleOf(item.Update.Source, item.Update.Id)?.Rule switch
        {
            UpdateRule.StayAtVersion => "You chose to stay at a version",
            UpdateRule.SkipVersion => "You skipped this version",
            _ => "Left out by the settings"
        }
    };

    private Row ResultRow((string Key, BatchExecutionItem Item) result)
    {
        var (text, tone) = InShort(result.Item);
        return new Row($"result {result.Key}", result.Item.Name) { Picture = _pictures.For(result.Item.Name, result.Item.Id), Value = text, Tone = tone, Path = Result + result.Key };
    }

    private static (string Text, Tone Tone) InShort(BatchExecutionItem result) => result switch
    {
        { WentBack: true } => ("Old version is back", Tone.Wait),
        { Outcome: "Succeeded", NeedsRestart: true } => ("Restart to finish", Tone.Wait),
        { Outcome: "Succeeded", NeedsReopen: true } => ("Open it again", Tone.Wait),
        { Outcome: "Succeeded", Verified: false } => ("Not confirmed", Tone.Wait),
        { Outcome: "Succeeded" } => ("Updated", Tone.Good),
        { Outcome: "Failed" } => ("Failed", Tone.Bad),
        { Outcome: "Cancelled" } => ("Stopped", Tone.Quiet),
        _ => ("Not updated", Tone.Wait)
    };
}
