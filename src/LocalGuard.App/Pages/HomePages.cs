using Avalonia.Media;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <summary>What the buttons on Home start.</summary>
public sealed record HomeActions
{
    public required Func<Task> Scan { get; init; }
    public required Func<Task> LookOnline { get; init; }
    public required Action Stop { get; init; }
    public required Func<SecurityCheckResult, Task> FixCheck { get; init; }
    public required Func<BrokerActionId, string?, string, Task> Run { get; init; }
    public required Func<IReadOnlyList<PendingUpdateItem>, Task> Update { get; init; }

    /// <summary>All of these at once, with one question.</summary>
    public required Func<IReadOnlyList<TodoItem>, Task> FixAll { get; init; }
    public required Func<Task> Restart { get; init; }
    public required Action<WindowsPage> OpenWindows { get; init; }
    public required Func<Task> UpdateLocalGuard { get; init; }
    public required Action ForgetWarning { get; init; }
    public required Func<bool> ShowsTechnicalDetails { get; init; }

    /// <summary>The picture of an app by its name.</summary>
    public Func<string, IImage?> PictureOf { get; init; } = _ => null;
}

/// <summary>What is running right now.</summary>
/// <param name="CanStop">Some work, such as an installer that Windows runs, cannot be stopped halfway.</param>
/// <param name="Progress">Only of a scan, which knows all of its steps.</param>
public sealed record RunningWork(string Text, bool CanStop, ScanProgress? Progress = null);

/// <summary>Home, with a page for each problem. The problems are those of the reports, so both always give the same advice.</summary>
public sealed class HomePages(HomeActions actions) : IPageSource
{
    public const string Root = "home";
    private const string More = "home/more";
    private const string Warning = "home/warning";
    private const string Hint = "home/hint/";
    private const string Problem = "home/";

    private DeviceScanSnapshot? _scan;
    private TodoResult _todo = new([], []);
    private RunningWork? _work;
    private string _checkedText = string.Empty;
    private string _warning = string.Empty;
    private string _ownUpdate = string.Empty;

    public event EventHandler? Changed;

    /// <summary>Not a problem on this list means that nothing asks for action, not that everything is known.</summary>
    public IReadOnlyList<TodoItem> Problems { get; private set; } = [];

    private IReadOnlyList<TodoItem> NotKnown { get; set; } = [];

    public void ShowWork(RunningWork? work) => Set(ref _work, work);

    /// <summary>Such as "Checked 5 minutes ago".</summary>
    public string CheckedText { get => _checkedText; set => Set(ref _checkedText, value); }

    /// <summary>What went wrong with the saved scans, or empty.</summary>
    public string StorageWarning { get => _warning; set => Set(ref _warning, value); }

    /// <summary>Which newer LocalGuard exists, or empty.</summary>
    public string OwnUpdate { get => _ownUpdate; set => Set(ref _ownUpdate, value); }

    public void Show(DeviceScanSnapshot scan, MaintenancePlan? plan)
    {
        _scan = scan;
        _todo = TodoList.Build(scan, plan);
        Problems = [.. _todo.Items.Where(i => i.Urgency != TodoUrgency.NotChecked)];
        NotKnown = [.. _todo.Items.Where(i => i.Urgency == TodoUrgency.NotChecked)];
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public Page? Build(string path) => path switch
    {
        Root => Home(),
        More => MorePage(),
        Warning => WarningPage(),
        _ when path.StartsWith(Hint, StringComparison.Ordinal) => HintPage(path[Hint.Length..]),
        _ when path.StartsWith(Problem, StringComparison.Ordinal) => ProblemPage(path[Problem.Length..]),
        _ => null
    };

    /// <summary>The open problems of one part of the app, for the top of its first page. They look the same as on Home.</summary>
    public IReadOnlyList<Group> ProblemsOf(string screen) => ProblemGroups([.. Problems.Where(p => IsAbout(p, screen))]);

    /// <summary>A hole belongs to Security and also to Updates when an update closes it.</summary>
    public static bool IsAbout(TodoItem problem, string screen) => problem.About == screen || problem.Place?.Screen == screen;

    public static string PathOf(TodoItem item) => Problem + item.Id;

    /// <summary>The same topic has the same picture everywhere, however urgent it is.</summary>
    public static PageIcon IconOf(TodoIcon topic) => Enum.Parse<PageIcon>(topic.ToString());

    private Page Home()
    {
        if (_work?.Progress is { } progress) return Scanning(progress);
        List<Group> groups = [.. ProblemGroups(Problems)];
        groups.AddGroup("Not known yet", NotKnown.Select(RowOf), Tone.Unknown);
        if (LocalGuardRows() is { Count: > 0 } own) groups.Add(new Group("LocalGuard", own));
        if (Problems.Count == 0 && _scan is { } scan) groups.Add(new Group(string.Empty, FactsOf(scan)));

        var (title, lead) = Headline();
        return new Page
        {
            Kind = PageKind.Home, Title = title, Lead = lead, Groups = groups,
            Score = new Score(_scan is null ? null : DeviceReportBuilder.ComputeHealthScore(_scan), ToneOfAll()),
            Buttons = HomeButtons(),
            Hint = _scan is not null && Problems.Count > 0 ? new Row("more", MoreAbout) { Path = More } : null
        };
    }

    /// <summary>What is being looked at right now, so that the result is no surprise.</summary>
    private Page Scanning(ScanProgress progress) => new()
    {
        Kind = PageKind.Home, Title = "Scanning", Groups = PageParts.GroupsOf(progress), Score = new Score(progress.Percent, Tone.Quiet, IsProgress: true),
        Buttons = _work is { CanStop: true } ? [new PageButton(PageParts.StopText, actions.Stop, ButtonRole.Second)] : []
    };

    private IReadOnlyList<PageButton> HomeButtons()
    {
        var isFree = _work is null;
        var together = _scan is { } scan ? Problems.Where(p => ProblemFixer.CanFix(p, scan)).ToList() : [];
        return together.Count < 2 ? [new PageButton(ButtonNames.ScanPc, actions.Scan) { IsReady = isFree }]
            : [new PageButton(ButtonNames.FixAll, () => actions.FixAll(together)) { IsReady = isFree }, new PageButton(ButtonNames.ScanPc, actions.Scan, ButtonRole.Second) { IsReady = isFree }];
    }

    private (string Title, string Lead) Headline()
    {
        if (_scan is not { } scan) return ("Not checked yet", "A scan only looks. It changes nothing.");
        if (Problems.Count > 0) return (Problems.Count == 1 ? "1 problem" : $"{Problems.Count} problems", CheckedText);
        return (NotKnown.Count == 0 && scan.Coverage.IsComplete ? "All good" : "No problems found", CheckedText);
    }

    private Tone ToneOfAll() =>
        _scan is null ? Tone.Quiet
        : Problems.Any(p => p.Urgency == TodoUrgency.FixNow) ? Tone.Bad
        : Problems.Count > 0 ? Tone.Wait
        : Tone.Good;

    private const string MoreAbout = "More about this PC";

    private List<Group> ProblemGroups(IReadOnlyList<TodoItem> problems)
    {
        List<Group> groups = [];
        groups.AddGroup("Fix now", problems.Where(p => p.Urgency == TodoUrgency.FixNow).Select(RowOf), Tone.Bad);
        groups.AddGroup("Can wait", problems.Where(p => p.Urgency == TodoUrgency.FixSoon).Select(RowOf), Tone.Later);
        return groups;
    }

    // Only what is urgent has its button right here. One more button on every row would hide which one matters
    private Row RowOf(TodoItem item) => new(item.Id, item.Title)
    {
        Icon = IconOf(item.Icon), Picture = PictureOf(item), Note = item.Version, Path = PathOf(item), IsBig = item.Urgency == TodoUrgency.FixNow,
        Button = item.Urgency == TodoUrgency.FixNow && FixFor(item) is { } fix ? new RowButton(fix.Verb, fix.Run) : null
    };

    private IImage? PictureOf(TodoItem item) => item.AppName is { } app ? actions.PictureOf(app) : null;

    private List<Row> LocalGuardRows()
    {
        List<Row> rows = [];
        if (OwnUpdate.Length > 0) rows.Add(new Row("own-update", "A newer LocalGuard is ready") { Icon = PageIcon.Protected, Button = new RowButton(ButtonNames.UpdateNow, actions.UpdateLocalGuard) });
        if (StorageWarning.Length > 0) rows.Add(new Row("warning", "Saved scans were lost") { Icon = PageIcon.Warning, Path = Warning });
        return rows;
    }

    private IEnumerable<Row> FactsOf(DeviceScanSnapshot scan)
    {
        yield return new Row("checks", ButtonNames.SeeEveryCheck) { Value = $"{scan.Coverage.Answered} of {scan.Coverage.Expected} done", Path = ActivityPages.ChecksPath };
        yield return new Row("more", MoreAbout) { Path = More };
    }

    private Page MorePage()
    {
        List<Group> groups = [];
        groups.AddGroup("Small hints", Hints.Select(h => new Row(h.Key, h.Item.Title) { Icon = IconOf(TodoList.IconFor(h.Item)), Path = Hint + h.Key }));
        if (_scan?.TrendReport is { } trends)
        {
            var known = trends.Indicators.Where(t => t.Now.Length > 0).ToList();
            groups.Add(known.Count == 0
                ? new Group("Compared with earlier scans", [new TextRow("none", trends.Summary)])
                : new Group("Compared with earlier scans", known.Select(t => new Row(t.Metric, t.Metric) { Note = t.Before == t.Now ? string.Empty : t.Direction, Value = t.Before == t.Now ? t.Now : $"{t.Before} → {t.Now}", Tone = ToneOf(t.Status) })) { Detail = $"{trends.SnapshotsAnalyzed} scans" });
        }

        if (_scan is { } scan)
        {
            groups.Add(new Group("This PC", StateOf(scan)));
            groups.Add(new Group(string.Empty, [new Row("checks", ButtonNames.SeeEveryCheck) { Icon = PageIcon.Checks, Value = $"{scan.Coverage.Answered} of {scan.Coverage.Expected} done", Path = ActivityPages.ChecksPath }]));
        }

        return new Page { Kind = PageKind.Hub, Title = MoreAbout, Groups = groups };
    }

    private static IEnumerable<Row> StateOf(DeviceScanSnapshot scan)
    {
        yield return new Row("on", "Running for") { Value = scan.OsInfo.Uptime is { } up ? up.TotalDays >= 1 ? $"{(int)up.TotalDays} days, {up.Hours} hours" : $"{up.Hours} hours, {up.Minutes} minutes" : "Unknown" };
        yield return new Row("restart", "Restart") { Value = scan.OsInfo.PendingReboot switch { true => "Needed", false => "Not needed", null => "Unknown" }, Tone = scan.OsInfo.PendingReboot == true ? Tone.Wait : Tone.Quiet };
        if (scan.OsInfo.PendingRebootReasons.Count > 0) yield return new TextRow("why", string.Join(" ", scan.OsInfo.PendingRebootReasons));
        var whyUnknown = scan.Coverage.WhyUnknown("Diagnostics.CacheFootprints");
        yield return new Row("space", "Space that can be freed") { Value = whyUnknown is null ? SizeText.OfMb(scan.Diagnostics.TotalReclaimableCacheMb) : "Not fully measured" };
    }

    private static Tone ToneOf(HealthStatus status) => status switch
    {
        HealthStatus.Critical => Tone.Bad,
        HealthStatus.AttentionRequired => Tone.Wait,
        _ => Tone.Quiet
    };

    // A problem that is solved while its page is open
    private static Page Solved() => new() { Kind = PageKind.One, Icon = PageIcon.Protected, Title = "This is solved" };

    private Page ProblemPage(string id)
    {
        if (_todo.Items.FirstOrDefault(i => i.Id == id) is not { } item) return Solved();
        var fix = FixFor(item);
        var (groups, buttons) = ThingsOf(id, item.Things, item.Updates);
        var place = item.InWindows is null && buttons.Count == 0 && groups.Count == 0 ? ElsewherePath(item.Place) : null;
        var steps = fix is null && buttons.Count == 0 ? StepsOf(item, groups.Count > 0 || place is not null).ToList() : [];
        if (steps.Count > 0) groups.Insert(0, new Group("What to do", steps));
        if (fix is null && item.Note.Length > 0) groups.Add(new Group("Good to know", [new TextRow("note", WithoutTheWay(item.Note, item.Place))]));
        if (actions.ShowsTechnicalDetails() && _scan?.Findings.Find(f => f.RuleId == id) is { } finding)
        {
            groups.AddGroup("Technical details", [PageParts.Danger(finding.Severity), PageParts.Fact("Kind", finding.Category), .. finding.TechnicalDetails.Length > 0 ? [new TextRow("details", finding.TechnicalDetails)] : Array.Empty<Row>()]);
        }

        return new Page
        {
            Kind = PageKind.One, Icon = IconOf(item.Icon), Picture = PictureOf(item), Title = item.Title, Groups = groups,
            Lead = groups.Exists(g => g.All.Any(r => r.Title == SecurityPages.Attacks)) ? string.Empty : item.Why, // a fact says it already
            Buttons = _work is not null ? []
                : fix is not null ? [new PageButton(fix.Verb, fix.Run)]
                : buttons.Count > 0 ? buttons
                : item.InWindows is { } help ? [new PageButton(ButtonNames.OpenInWindows, () => actions.OpenWindows(help.Page))]
                : place is not null ? [new PageButton($"Open {item.Place!.Tab ?? item.Place.Screen}", () => Opened?.Invoke(place))]
                : []
        };
    }

    /// <summary>The things themselves with their buttons, as their part of the app shows them. Nobody has to go there for them.</summary>
    private (List<Group> Groups, IReadOnlyList<PageButton> Buttons) ThingsOf(string id, IReadOnlyList<TodoThing> things, IReadOnlyList<PendingUpdateItem> updates)
    {
        if (About(id, updates) is { } there) return ([.. there.Groups], there.Buttons);
        List<Group> groups = [];
        groups.AddGroup(string.Empty, things.Select(PageParts.RowOf));
        return (groups, []);
    }

    /// <summary>The reports need the way to the place. Here everything is already below the problem.</summary>
    private static string WithoutTheWay(string text, GuidePlace? place)
    {
        var way = place is null ? null : new[] { $"Open {place.Text}. ", $"Open {place.Text} and " }.FirstOrDefault(w => text.StartsWith(w, StringComparison.Ordinal));
        return way is null ? text : char.ToUpperInvariant(text[way.Length]) + text[(way.Length + 1)..];
    }

    /// <param name="isAtThePlace">What the steps lead to is already here, or one button away.</param>
    private static IEnumerable<Row> StepsOf(TodoItem item, bool isAtThePlace)
    {
        var steps = (item.InWindows?.Steps ?? (isAtThePlace ? TodoList.StepsAtThePlace(item) : item.Steps)).Where(s => s != TodoList.CheckStep).ToList(); // its button is on this page
        return steps.Select((step, i) => new TextRow($"{i}", step, steps.Count > 1 ? i + 1 : null));
    }

    /// <summary>What another part of the app shows about a problem, or null.</summary>
    public Func<string, IReadOnlyList<PendingUpdateItem>, Page?> About { get; set; } = (_, _) => null;

    /// <summary>A button on a page leads to another part of the app.</summary>
    public Action<string>? Opened { get; set; }

    private List<(string Key, DiagnosticFinding Item)> Hints => _todo.SmallHints.Keyed(h => h.RuleId);

    private Page HintPage(string key)
    {
        if (Hints.FirstOrDefault(h => h.Key == key).Item is not { } hint) return Solved();
        var (groups, buttons) = ThingsOf(hint.RuleId, TodoThings.Of(hint, _scan!), []);
        if (buttons.Count == 0 && hint.Recommendation.Length > 0) groups.Insert(0, new Group("What to do", [new TextRow("do", WithoutTheWay(hint.Recommendation, FindingPlaces.For(hint, _scan!.SecurityPosture)))]));
        return new Page { Kind = PageKind.One, Icon = IconOf(TodoList.IconFor(hint)), Title = hint.Title, Lead = hint.PlainSummary, Groups = groups, Buttons = _work is null ? buttons : [] };
    }

    private Page WarningPage() => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Warning, Title = "Saved scans were lost", Lead = StorageWarning,
        Buttons = StorageWarning.Length > 0 ? [new PageButton("Dismiss", actions.ForgetWarning)] : []
    };

    /// <summary>What LocalGuard can do itself with one click, or null.</summary>
    private Fix? FixFor(TodoItem item)
    {
        if (_scan is not { } scan) return null;
        if (item.Id == "updates.unknown") return new Fix(ButtonNames.LookForUpdates, actions.LookOnline);
        if (item.Id == "coverage.gaps") return item.Place?.Entry?.Id == "ProbeFirmware" ? new Fix(ButtonNames.ProbeFirmware, () => actions.Run(BrokerActionId.CollectPrivilegedHardwareProbe, null, item.Title)) : new Fix(ButtonNames.ScanPc, actions.Scan);

        if (item.Updates.Count > 0) return new Fix(item.Updates.Count == 1 ? ButtonNames.Update : ButtonNames.UpdateAll, () => actions.Update(item.Updates));
        if (item.Place?.Entry?.Id == "RestartPc") return new Fix(ButtonNames.RestartPc, actions.Restart);
        if (item.Place?.Entry?.Actions is [BrokerActionId.WindowsUpdateInstall or BrokerActionId.CreateRestorePoint]) return new Fix(Question.VerbOf(item.Place.Entry.Actions[0]), () => actions.Run(item.Place.Entry.Actions[0], null, item.Title));

        const string security = "security.";
        if (item.Id.StartsWith(security, StringComparison.Ordinal) && scan.SecurityPosture.Checks.Find(c => c.Id == item.Id[security.Length..]) is { } check)
        {
            return check.SuggestedBrokerAction is null ? null : new Fix(Question.VerbOf(check.SuggestedBrokerAction.Value), () => actions.FixCheck(check));
        }

        return scan.Findings.Find(f => f.RuleId == item.Id) is { SuggestedBrokerAction: { } action } finding
            ? new Fix(Question.VerbOf(action), () => actions.Run(action, finding.SuggestedTargetId, finding.Title))
            : null;
    }

    private static string? ElsewherePath(GuidePlace? place) => place?.Screen == ScreenNames.Home ? null : place?.Path;

    private void Set<T>(ref T field, T value)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private sealed record Fix(string Verb, Func<Task> Run);
}
