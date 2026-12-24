using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;

namespace LocalGuard.App.Pages;

// Reports and the log
public sealed partial class ActivityPages
{
    private const string LogPath = "activity/log";
    private const string OneLine = "activity/log/";

    /// <summary>Drawing thousands of lines at once would make the window stand still.</summary>
    private const int MostLinesShown = 200;

    private static readonly (ReportKind Kind, string Name, PageIcon Icon)[] Kinds =
    [
        (ReportKind.WebPage, ButtonNames.SaveWebPage, PageIcon.Web), (ReportKind.Pdf, ButtonNames.SavePdf, PageIcon.Pdf), (ReportKind.Text, ButtonNames.SaveText, PageIcon.Text),
        (ReportKind.Markdown, ButtonNames.SaveMarkdown, PageIcon.Text), (ReportKind.AppsTable, ButtonNames.SaveAppsTable, PageIcon.Table), (ReportKind.ShortForAi, ButtonNames.SaveShortForAi, PageIcon.Assistant),
        (ReportKind.EverythingForAi, ButtonNames.SaveEverythingForAi, PageIcon.Data), (ReportKind.ForSupport, ButtonNames.SaveForSupport, PageIcon.Mail)
    ];

    private Page ReportsPage()
    {
        var folder = new Group(string.Empty, [new Row("folder", ButtonNames.SavedReports) { Icon = PageIcon.Folder, Outside = _reports.OpenFolder }]);
        if (!_reports.CanSave)
        {
            return new Page { Kind = PageKind.One, Icon = PageIcon.Assistant, Title = "No report yet", Lead = _shell.Lead("Scan the PC first."), Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Rescan)), Groups = [folder] };
        }

        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Assistant, Title = "Ask an AI about this PC", Lead = "Copy the report and paste it into your AI.", Buttons = [new PageButton(ButtonNames.CopyReport, _reports.CopyAsync)],
            Groups =
            [
                new Group("Save a report", Kinds.Select(k => new Row($"{k.Kind}", k.Name)
                {
                    Icon = k.Icon, Busy = _reports.Saving == k.Kind ? "Saving" : string.Empty, Value = _reports.IsSaved(k.Kind) ? "Saved" : string.Empty, Tone = _reports.IsSaved(k.Kind) ? Tone.Good : Tone.Quiet,
                    Button = _reports.Saving is null ? new RowButton(ButtonNames.SaveReport, () => _reports.SaveAsync(k.Kind)) : null
                }))
                {
                    Most = 3, Footer = _reports.HidesPersonalDetails ? "Your name is hidden. LocalGuard sends nothing." : "Reports contain your name and this PC's name. LocalGuard sends nothing."
                },
                folder
            ]
        };
    }

    // ---- log

    private string LogText() => _log.Lines switch
    {
        null => string.Empty,
        _ when _log.Warning.Length > 0 => "Not complete",
        [] => "Empty",
        var lines => lines.Count(l => l.Level is LogLevel.Error or null) is > 0 and var errors ? Words.Count(errors, "error") : "No errors"
    };

    private Page LogPage()
    {
        var read = _log.Lines; // taken once, so the whole page is about the same lines
        _log.Need();
        List<Group> groups = [];
        if (_log.Warning.Length > 0) groups.Add(new Group("Lines are missing", [new TextRow("warning", _log.Warning)]) { Sign = Tone.Wait });

        var lines = read ?? [];
        // The number counts from the oldest line, so it stays the same line while new ones are added on top
        var found = lines.Select((line, i) => (Line: line, Id: lines.Count - i)).Where(l => (!_log.OnlyProblems || l.Line.IsProblem) && _logSearch.Finds(l.Line.Message, l.Line.Component, l.Line.Detail)).ToList();
        groups.Add(new Group(string.Empty, found.Count > 0 ? found.Take(MostLinesShown).Select(l => LineRow(l.Line, l.Id)) : [new TextRow("none", read is null ? "Reading…" : lines.Count == 0 ? "The log is empty." : "No line matches.")])
        {
            Most = 20, Footer = found.Count > MostLinesShown ? $"The newest {MostLinesShown} of {found.Count}. The search looks through all of them." : string.Empty
        });
        if (_log.Folder is { } folder) groups.Add(new Group(string.Empty, [_shell.Folder("folder", ButtonNames.LogFolder, folder)]));

        var problems = lines.Count(l => l.IsProblem);
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.Log, Search = _logSearch, Groups = groups,
            Lead = read is null ? "Reading…" : lines.Count == 0 ? string.Empty : problems == 0 ? $"No warnings in the newest {Words.Count(lines.Count, "line")}." : $"{Words.Count(problems, "warning")} in the newest {lines.Count} lines.",
            Buttons = [new PageButton(ButtonNames.ReadLogAgain, _log.ReadAsync, ButtonRole.Second), new PageButton(_log.OnlyProblems ? ButtonNames.ShowAll : ButtonNames.OnlyProblems, () => _log.ShowOnlyProblems(!_log.OnlyProblems), ButtonRole.Second)]
        };
    }

    private static Row LineRow(LogLine line, int id) => new($"{id}", line.Message)
    {
        Value = line.Time is { } time ? time.LocalDateTime.ToString(time.LocalDateTime.Date == DateTime.Now.Date ? "t" : "MMM d, t", CultureInfo.CurrentCulture) : "Unknown time",
        Tone = line.Level is LogLevel.Error or null ? Tone.Bad : line.IsProblem ? Tone.Wait : Tone.Quiet, Path = $"{OneLine}{id}"
    };

    private Page LinePage(string id)
    {
        var lines = _log.Lines ?? [];
        if (!int.TryParse(id, CultureInfo.InvariantCulture, out var number) || number < 1 || number > lines.Count) return PageParts.Gone("This line is no longer there", "The log was read again.");
        var line = lines[^number];
        List<Group> groups = [new Group("What it says", [new TextRow("message", line.Message)])];
        if (line.Detail.Length > 0) groups.Add(new Group("Details", [new TextRow("detail", line.Detail)]));
        groups.Add(new Group(string.Empty, [PageParts.Fact("When", line.Time is { } time ? Details.WhenExactly(time) : "Unknown"), PageParts.Fact("Part of LocalGuard", line.Component)]));
        return new Page
        {
            Kind = PageKind.One, Icon = line.IsProblem ? PageIcon.Warning : PageIcon.Text, Title = line.Level switch { LogLevel.Info => "Note", LogLevel.Warn => "Warning", LogLevel.Error => "Error", _ => "Damaged line" }, Groups = groups
        };
    }
}
