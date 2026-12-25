using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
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
    private const string Maker = "updates/maker/";

    private readonly UpdatesViewModel _updates;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly HashSet<string> _chosen = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True while updates are being ticked.</summary>
    private bool _isChoosing;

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
            _ when path.StartsWith(Maker, StringComparison.Ordinal) => MakerPage(path[Maker.Length..]),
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
        if (_isChoosing && _shell.Work() is null) return Choosing(ready);
        var urgent = ready.Where(IsUrgent).ToList();
        List<Group> groups = [];
        if (WithoutAnswer.Count > 1) groups.AddGroup("No answer", WithoutAnswer.Select(s => new Row($"none:{s}", s)), Tone.Unknown);
        groups.AddGroup("Last updates", Results.Select(ResultRow), footer: _updates.LastSummary);
        groups.AddGroup("Crash since their update", Crashing.Select(c => new Row($"crash {c.Key}", c.Item.Name) { Picture = _pictures.For(c.Item.Name, null), Value = $"{Words.Count(c.Item.Crashes, "crash", "crashes")}", Path = Crash + c.Key }), Tone.Bad);
        groups.AddGroup("Fix now", urgent.Select(RowOf), Tone.Bad);
        foreach (var source in BySource(ready.Except(urgent))) groups.AddGroup(source.Key, source.Select(RowOf).Concat(source.Key == UpdateGroup.Windows.Name ? WindowsItself() : []));
        if (!groups.Exists(g => g.Heading == UpdateGroup.Windows.Name)) groups.AddGroup(UpdateGroup.Windows.Name, WindowsItself());
        groups.AddGroup(UpdateGroup.Drivers.Name, Optional().Select(RowOf), detail: "Optional");
        groups.AddGroup("Held back", HeldBack().Select(i => HeldRow(i, WhyHeld(i))));
        AddWhatNeedsThePerson(groups);

        return new Page
        {
            Kind = PageKind.Hub, Title = Title(ready.Count), Lead = Lead(ready), Groups = groups,
            Buttons = !_updates.HasLookedOnline ? _shell.Buttons(new PageButton(ButtonNames.LookForUpdates, _shell.LookOnline))
                : _shell.Buttons(new PageButton(ButtonNames.LookAgain, _shell.LookOnline, ButtonRole.Second),
                    ready.Count + Optional().Count > 1 ? new PageButton(ButtonNames.Select, () => Choose(true), ButtonRole.Second) : null,
                    ready.Count > 0 ? new PageButton(ButtonNames.UpdateAll, _updates.UpdateAllAsync) : null)
        };
    }

    /// <summary>The same lists with a tick box beside each update.</summary>
    private Page Choosing(IReadOnlyList<MaintenancePlanItem> ready)
    {
        List<Group> groups = [];
        foreach (var source in BySource(ready)) groups.AddGroup(source.Key, source.Select(TickOf));
        groups.AddGroup(UpdateGroup.Drivers.Name, Optional().Select(TickOf), detail: "Optional");
        return new Page
        {
            Kind = PageKind.Hub, Title = Title(ready.Count), Lead = Lead(ready), Groups = groups,
            Buttons = _shell.Buttons(new PageButton("Cancel", () => Choose(false), ButtonRole.Second), _chosen.Count > 0 ? new PageButton($"{ButtonNames.UpdateSelected} ({_chosen.Count})", UpdateChosenAsync) : null)
        };
    }

    /// <summary>In the order in which people look for a name.</summary>
    private static IEnumerable<IGrouping<string, MaintenancePlanItem>> BySource(IEnumerable<MaintenancePlanItem> updates) =>
        updates.GroupBy(i => UpdateGroup.Of(i.Update).Name, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase);

    private List<MaintenancePlanItem> Optional() => [.. _updates.Plan.Items.Where(i => i.Disposition == PlanItemDisposition.OptionalDriver)];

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
        if (ready.Count(i => _updates.HoleOf(i.Update) is not null) is > 0 and var holes) parts.Add(holes == 1 ? "1 fixes a vulnerability." : $"{holes} fix vulnerabilities.");
        if (_updates.Plan.Items.Count - ready.Count is > 0 and var held) parts.Add($"{held} more {(held == 1 ? "is" : "are")} held back.");
        if (WithoutAnswer.Count > 0) parts.Add($"No answer from {(WithoutAnswer.Count == 1 ? WithoutAnswer[0] : Words.Count(WithoutAnswer.Count, "source"))}.");
        return string.Join(" ", parts);
    }

    private bool IsUrgent(MaintenancePlanItem item) => _updates.HoleOf(item.Update) is { } hole && TodoList.UrgencyOf(hole) == TodoUrgency.FixNow;

    /// <summary>No update in the list only means "up to date" when Windows answered.</summary>
    private bool IsWindowsUpToDate => _updates.HasLookedOnline && !WithoutAnswer.Contains("Windows Update", StringComparer.Ordinal) && !_updates.Plan.Items.Exists(i => UpdateGroup.Of(i.Update) == UpdateGroup.Windows);

    private IEnumerable<Row> WindowsItself()
    {
        yield return new Row("all", "All Windows updates") { Icon = PageIcon.Windows, Value = IsWindowsUpToDate ? "Up to date" : string.Empty, Button = IsWindowsUpToDate ? null : _shell.RowButton(ButtonNames.InstallWindowsUpdates, _updates.InstallWindowsUpdatesAsync) };
        if (HasLinux) yield return new Row("linux", "Linux part of Windows") { Icon = PageIcon.Terminal, Button = _shell.RowButton(ButtonNames.UpdateWslKernel, _updates.UpdateLinuxPartAsync) };
    }

    /// <summary>Also true when it could not be checked.</summary>
    private bool HasLinux => _updates.Scan is not { } scan || scan.SoftwareInventory.WslDistros.Count > 0 || scan.Coverage.WhyUnknown("SoftwareInventory.WslDistros") is not null;

    private void Choose(bool isChoosing)
    {
        _chosen.Clear();
        _isChoosing = isChoosing;
        Tell();
    }

    private async Task UpdateChosenAsync()
    {
        List<string> keys = [.. _chosen];
        Choose(false);
        await _updates.UpdateAsync(keys);
    }

    private TickRow TickOf(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new TickRow(key, NameOf(item.Update), _chosen.Contains(key), ticked =>
        {
            if (ticked) _chosen.Add(key);
            else _chosen.Remove(key);
            Tell();
        }) { Picture = PictureOf(item.Update), Icon = IconOf(item.Update), Value = ChangeOf(item.Update) };
    }

    private static string ChangeOf(PendingUpdateItem update) => update.CurrentVersion == NotInstalled ? update.AvailableVersion : $"{update.CurrentVersion} → {update.AvailableVersion}";

    private static string NameOf(PendingUpdateItem update) => UpdateGroup.Of(update) == UpdateGroup.Windows ? AppNames.ShownUpdate(update.Name) : update.FriendlyName ?? update.Name;

    private Row RowOf(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, NameOf(item.Update))
        {
            Picture = PictureOf(item.Update), Icon = IconOf(item.Update), Value = ChangeOf(item.Update), Path = One + key,
            Busy = _updates.Doing.GetValueOrDefault(key, string.Empty), Button = _shell.RowButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key))
        };
    }

    private Row HeldRow(MaintenancePlanItem item, string why)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, NameOf(item.Update)) { Picture = PictureOf(item.Update), Icon = IconOf(item.Update), Value = why, Path = One + key };
    }

    /// <summary>A part of Windows has the picture of Windows, not the first letter of its long name.</summary>
    private static PageIcon? IconOf(PendingUpdateItem update) => UpdateGroup.Of(update) == UpdateGroup.Windows ? PageIcon.Windows : null;

    private Avalonia.Media.IImage? PictureOf(PendingUpdateItem update) => UpdateGroup.Of(update) == UpdateGroup.Windows ? null : _pictures.For(update.Name, update.Id);

    /// <summary>What failed or needs a new install has its own group.</summary>
    private IEnumerable<MaintenancePlanItem> HeldBack() =>
        _updates.Plan.Items.Where(i => !UpdatesViewModel.IsReady(i) && i.Disposition != PlanItemDisposition.OptionalDriver).Except(Stuck()).OrderBy(WhyHeld, StringComparer.Ordinal).ThenBy(i => i.Update.Name, StringComparer.CurrentCultureIgnoreCase);

    /// <summary>The page of the update says it in full.</summary>
    private string WhyHeld(MaintenancePlanItem item) => item.Disposition switch
    {
        PlanItemDisposition.DeferredByLock => "Open right now",
        PlanItemDisposition.SkippedOverlap => "Another source updates it",
        PlanItemDisposition.ExcludedByUser when _updates.RuleOf(item.Update.Source, item.Update.Id) is null => $"Updates from {SourceNames.Title(item.Update.Source)} are off",
        PlanItemDisposition.ExcludedByUser => "You chose never",
        PlanItemDisposition.WaitingForAge => item.ReadyUtc is { } ready ? $"Waits until {Details.ShortDay(ready)}" : "Just came out",
        PlanItemDisposition.UnknownVersion => "Installed version unknown",
        _ => _updates.RuleOf(item.Update.Source, item.Update.Id)?.Rule switch
        {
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
