using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <summary>Activity: what changed, what LocalGuard did, every check, reports and the log.</summary>
public sealed partial class ActivityPages : IPageSource
{
    public const string Root = "activity";
    public const string ChecksPath = "activity/checks";
    private const string Changes = "activity/changes";
    private const string Did = "activity/did";
    private const string OneAction = "activity/did/";
    private const string Scans = "activity/scans";
    private const string OneScan = "activity/scan/";

    private readonly ActivityViewModel _activity;
    private readonly ReportsViewModel _reports;
    private readonly LogViewModel _log;
    private readonly Shell _shell;
    private readonly Func<Task> _checkAsAdministrator;
    private readonly Func<IReadOnlyList<TodoItem>> _problems;
    private readonly UpdateHistoryPages _history;
    private readonly SearchField _didSearch;
    private readonly SearchField _checkSearch;
    private readonly SearchField _logSearch;
    private bool _showsEveryAction;

    public ActivityPages(ActivityViewModel activity, ReportsViewModel reports, LogViewModel log, Shell shell, Func<Task> checkAsAdministrator, Func<IReadOnlyList<TodoItem>> problems, UpdateHistoryPages history)
    {
        (_activity, _reports, _log, _shell, _checkAsAdministrator, _problems, _history) = (activity, reports, log, shell, checkAsAdministrator, problems, history);
        _didSearch = new SearchField("Search what was done", Tell);
        _checkSearch = new SearchField("Search checks", Tell);
        _logSearch = new SearchField("Search the log", Tell);
        activity.Changed += (_, _) =>
        {
            log.Forget(); // everything that is done also writes to the log
            Tell();
        };
        reports.Changed += (_, _) => Tell();
        log.Changed += (_, _) => Tell();
        history.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        Changes => ChangesPage(),
        Did => DidPage(),
        Scans => ScansPage(),
        ChecksPath => ChecksPage(),
        LeftOut => LeftOutPage(),
        Servers => ServersPage(),
        Never => NeverPage(),
        "activity/reports" => ReportsPage(),
        LogPath => LogPage(),
        _ when path.StartsWith(OneAction, StringComparison.Ordinal) => ActionPage(path[OneAction.Length..]),
        _ when path.StartsWith(OneScan, StringComparison.Ordinal) => ScanPage(path[OneScan.Length..]),
        _ when path.StartsWith(Area, StringComparison.Ordinal) => AreaPage(path[Area.Length..]),
        _ when path.StartsWith(OneCheck, StringComparison.Ordinal) => CheckPage(path[OneCheck.Length..]),
        _ when path.StartsWith(OneLine, StringComparison.Ordinal) => LinePage(path[OneLine.Length..]),
        _ => _history.Build(path)
    };

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private Page Hub()
    {
        _log.Need();
        List<Group> groups = [];
        if (_activity.Changes is { } changes) groups.Add(new Group($"New since {Lower(changes.PreviousTimestampUtc)}", ShortChanges(changes)));

        var coverage = _activity.Scan?.Coverage;
        groups.Add(new Group(string.Empty,
        [
            _history.Row,
            new Row("did", TabNames.DoneByLocalGuard) { Icon = PageIcon.Time, Value = _activity.Actions.FirstOrDefault(a => ActionNames.IsChange(a.Action)) is { } last ? $"Last {Lower(last.TimestampUtc)}" : "Nothing yet", Path = Did },
            new Row("scans", TabNames.EarlierScans) { Icon = PageIcon.Restore, Value = $"{_activity.Scans.Count}", Path = Scans },
            new Row("checks", TabNames.Checks) { Icon = PageIcon.Checks, Value = coverage is { Checks.Count: > 0 } ? $"{coverage.Answered} of {coverage.Expected}" : "Nothing yet", Path = ChecksPath },
            new Row("reports", TabNames.Reports) { Icon = PageIcon.Assistant, Path = "activity/reports" },
            new Row("log", TabNames.Log) { Icon = PageIcon.Text, Value = LogText(), Tone = _log.Warning.Length > 0 ? Tone.Wait : Tone.Quiet, Path = LogPath }
        ]));
        return new Page
        {
            Kind = PageKind.Hub, Title = ScreenNames.Activity, Lead = _activity.Scan is { } scan ? $"Last scan: {Lower(scan.TimestampUtc)}." : string.Empty,
            Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Scan)), Groups = groups
        };
    }

    // ---- what changed

    /// <summary>Problems one by one, apps only as numbers.</summary>
    private List<Row> ShortChanges(SnapshotDiff diff)
    {
        List<Row> rows = [.. ProblemRows(diff.NewFindings, "new", "New", Tone.Wait), .. ProblemRows(diff.ResolvedFindings, "solved", "Solved", Tone.Good)];
        void Add(string id, string title, int count)
        {
            if (count > 0) rows.Add(new Row(id, title) { Value = $"{count}", Path = Changes });
        }

        Add("updated", "Apps updated", diff.UpdatedApplications.Count);
        Add("added", "Apps added", diff.AddedApplications.Count);
        Add("removed", "Apps removed", diff.RemovedApplications.Count);
        Add("gaps", "Could not be compared", diff.NotComparable.Count);
        if (rows.Count == 0) rows.Add(new TextRow("none", "Nothing changed."));
        return rows;
    }

    private IEnumerable<Row> ProblemRows(IEnumerable<DiagnosticFinding> findings, string id, string value, Tone tone) =>
        findings.Select((f, i) => ProblemOf(f) is { } open
            ? new Row($"{id}{i}", open.Title) { Value = value, Tone = tone, Path = HomePages.PathOf(open) }
            : new Row($"{id}{i}", f.Title) { Value = value, Tone = tone, Path = value.Length > 0 ? Changes : null });

    /// <summary>The same problem has the same name and the same page everywhere, as long as it is there.</summary>
    private TodoItem? ProblemOf(DiagnosticFinding finding) => _problems().FirstOrDefault(p => p.Id == finding.RuleId);

    private Page ChangesPage()
    {
        if (_activity.Changes is not { } diff) return PageParts.Gone("Nothing to compare yet");
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.Changes, Lead = $"Since {Lower(diff.PreviousTimestampUtc)}.", Groups = LongChanges(diff)
        };
    }

    private List<Group> LongChanges(SnapshotDiff diff)
    {
        List<Group> groups = [];
        groups.AddGroup("New", ProblemRows(diff.NewFindings, "new", string.Empty, Tone.Quiet), Tone.Wait);
        groups.AddGroup("Solved", diff.ResolvedFindings.Select((f, i) => new TextRow($"{i}", f.Title)), Tone.Good);
        groups.AddGroup("Apps updated", diff.UpdatedApplications.Select((a, i) => new Row($"{i}", a.Name) { Value = $"{a.PreviousVersion} → {a.CurrentVersion}" }), detail: $"{diff.UpdatedApplications.Count}");
        groups.AddGroup("Apps added", diff.AddedApplications.Select((a, i) => new Row($"{i}", a.Name) { Value = $"{a.Version} · {SourceNames.Of(a.Source)}" }), detail: $"{diff.AddedApplications.Count}");
        groups.AddGroup("Apps removed", diff.RemovedApplications.Select((a, i) => new Row($"{i}", a.Name) { Value = $"{a.Version} · {SourceNames.Of(a.Source)}" }), detail: $"{diff.RemovedApplications.Count}");
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", diff.NotComparable.Count == 0 ? "Nothing changed." : "Nothing changed in what could be compared.")]));
        groups.AddGroup("Could not be compared", diff.NotComparable.Select((text, i) => new TextRow($"{i}", text)));
        return groups;
    }

    // ---- earlier scans

    private Page ScansPage()
    {
        if (_activity.Scans.Count == 0) return PageParts.Gone("No saved scan yet");
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.EarlierScans,
            Groups =
            [
                new Group(string.Empty, _activity.Scans.Select(s => new Row(s.Id, Details.When(s.TimestampUtc)) { Value = $"{s.Points} points", Path = s.Id == _activity.Scan?.Id ? null : OneScan + s.Id }))
            ]
        };
    }

    private Page ScanPage(string id)
    {
        if (_activity.CompareWith(id) is not var (old, diff) || _activity.Scan is not { } latest) return PageParts.Gone("This scan is no longer there");
        var (then, now) = (_activity.Scans.FirstOrDefault(s => s.Id == id), _activity.Scans.FirstOrDefault(s => s.Id == latest.Id));
        List<Group> groups = [];
        if (then is not null && now is not null)
        {
            groups.Add(new Group(string.Empty,
            [
                PageParts.Fact("Points", $"{then.Points} → {now.Points}"), PageParts.Fact("Problems", $"{then.Problems} → {now.Problems}"), PageParts.Fact("Apps", $"{then.Apps} → {now.Apps}")
            ]));
        }

        groups.AddRange(LongChanges(diff));
        return new Page { Kind = PageKind.Hub, Title = $"Since {Lower(old.TimestampUtc)}", Groups = groups };
    }

    // ---- what LocalGuard did

    private Page DidPage()
    {
        var shown = _activity.Actions
            .Where(a => (_showsEveryAction || !_didSearch.IsEmpty || ActionNames.IsChange(a.Action)) && _didSearch.Finds(ActionNames.Of(a.Action), a.Target, a.Reason, a.Details, ActionNames.ResultOf(a))).ToList();
        var days = shown.GroupBy(a => PageParts.Ago(a.TimestampUtc), StringComparer.Ordinal).ToList();
        List<Group> groups = [];
        foreach (var day in days.Take(DaysApart)) groups.AddGroup(day.Key, day.Select(a => ActionRow(a, withDay: false)));
        groups.AddGroup("Before that", days.Skip(DaysApart).SelectMany(d => d).Select(a => ActionRow(a, withDay: true)));
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", _didSearch.IsEmpty ? "Nothing yet." : "Nothing matches.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.DoneByLocalGuard, Search = _didSearch,
            Buttons = [new PageButton(_showsEveryAction ? ButtonNames.OnlyChanges : ButtonNames.ShowAll, () => { _showsEveryAction = !_showsEveryAction; Tell(); }, ButtonRole.Second)], Groups = groups
        };
    }

    private const int DaysApart = 6;

    private static Row ActionRow(AuditRecord action, bool withDay) => new($"{action.Id}", ActionNames.Of(action.Action))
    {
        Value = !ActionNames.Worked(action) ? ActionNames.ResultOf(action) : withDay ? PageParts.Ago(action.TimestampUtc) : Details.Clock(action.TimestampUtc.LocalDateTime),
        Tone = ActionNames.Worked(action) ? Tone.Quiet : Tone.Wait, Path = $"{OneAction}{action.Id}"
    };

    private Page ActionPage(string id)
    {
        if (_activity.Actions.FirstOrDefault(a => $"{a.Id}" == id) is not { } action) return PageParts.Gone("This is no longer listed");
        var result = ActionNames.ResultOf(action);
        List<Row> facts = [PageParts.Fact("When", Details.When(action.TimestampUtc))];
        if (action.Target.Length is > 0 and < 40) facts.Add(PageParts.Fact("What", action.Target));
        facts.Add(PageParts.Fact("Permission", ActionNames.PermissionOf(action)));
        if (ActionNames.ProofOf(action) is { Length: > 0 } proof) facts.Add(PageParts.Fact("Checked afterwards", proof));
        List<Group> groups = [new Group(string.Empty, facts)];
        if (action.Target.Length >= 40) groups.Add(new Group("What", [new TextRow("target", action.Target)]));
        if (action.Reason.Length > 0) groups.Add(new Group("Why", [new TextRow("reason", action.Reason)]));
        if (action.Details.Length > 0 && action.Details != action.Result) groups.Add(new Group("What it said", [new TextRow("details", action.Details)]));
        groups.AddTechnical(_shell, [PageParts.Fact("Name in the records", action.Action), PageParts.Fact("Part of LocalGuard", action.Source), PageParts.Fact("Result", action.Result.Length < 40 ? action.Result : "See above")]);
        return new Page { Kind = PageKind.One, Icon = ActionNames.Worked(action) ? PageIcon.Protected : PageIcon.Warning, Title = ActionNames.Of(action.Action), Lead = result, Groups = groups };
    }

    /// <summary>In the middle of a sentence.</summary>
    private static string Lower(DateTimeOffset time) => Details.When(time) is var at && (at.StartsWith("Today", StringComparison.Ordinal) || at.StartsWith("Yesterday", StringComparison.Ordinal)) ? at.ToLowerInvariant()[..1] + at[1..] : at;
}
