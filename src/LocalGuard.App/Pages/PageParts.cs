using LocalGuard.Core.Guide;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <summary>Small helpers that every part of the app describes its pages with.</summary>
internal static class PageParts
{
    /// <summary>A meter with one word. How high it is can be seen before it is read.</summary>
    public static Row Danger(FindingSeverity severity) => new("danger", "Danger")
    {
        Level = severity switch { FindingSeverity.Critical => 4, FindingSeverity.High => 3, FindingSeverity.Medium => 2, FindingSeverity.Low => 1, _ => 0 },
        Tone = severity >= FindingSeverity.High ? Tone.Bad : severity == FindingSeverity.Medium ? Tone.Wait : Tone.Quiet,
        Value = severity switch { FindingSeverity.Critical => "Very high", FindingSeverity.High => "High", FindingSeverity.Medium => "Medium", FindingSeverity.Low => "Low", _ => "Only a hint" }
    };

    /// <summary>Adds the group unless it would be empty.</summary>
    public static void AddGroup(this List<Group> groups, string heading, IEnumerable<Row> rows, Tone sign = Tone.Quiet, string footer = "", string detail = "")
    {
        var all = rows.ToList();
        if (all.Count > 0) groups.Add(new Group(heading, all) { Sign = sign, Footer = footer, Detail = detail });
    }

    /// <summary>While something runs, they wait. What runs and how to stop it is in the side menu, for every page.</summary>
    public static IReadOnlyList<PageButton> Buttons(this Shell shell, params PageButton?[] buttons) => [.. buttons.OfType<PageButton>().Select(b => shell.Work() is null ? b : b.Waiting())];

    public const string StopText = "Stop";

    /// <summary>A row button that waits while something runs.</summary>
    public static RowButton RowButton(this Shell shell, string text, Func<Task> run) => new(text, run) { IsReady = shell.Work() is null };

    /// <summary>The parts of the PC that a scan looks at, and the sources it asks for updates.</summary>
    public static IReadOnlyList<Group> GroupsOf(ScanProgress progress)
    {
        List<Group> groups = [new Group(string.Empty, progress.Steps.GroupBy(s => s.Area, StringComparer.Ordinal).Select(AreaRow))];
        groups.AddGroup("Asked for updates", progress.Sources.Select(SourceRow));
        return groups;
    }

    private static Row AreaRow(IGrouping<string, ScanStep> area)
    {
        var (done, all) = (area.Count(s => s.IsDone), area.Count());
        var isRunning = done < all && (done > 0 || area.Any(s => s.IsRunning));
        return new Row(area.Key, area.Key) { Icon = PictureOf(area.Key), Busy = isRunning ? $"{done} of {all}" : string.Empty, Value = done == all ? Words.Count(all, "check") : string.Empty, Tone = done == all ? Tone.Good : Tone.Quiet };
    }

    private static PageIcon PictureOf(string area) => area switch
    {
        "Drives and parts" => PageIcon.Chip,
        ScreenNames.Security => PageIcon.Shield,
        ScreenNames.Network => PageIcon.Network,
        ScreenNames.Apps => PageIcon.Apps,
        ScreenNames.Updates => PageIcon.Update,
        ScreenNames.Storage => PageIcon.Drive,
        "Restore points" => PageIcon.Restore,
        _ => PageIcon.Computer
    };

    private static Row SourceRow(ScanStep source) => new(source.Id, source.Title[(source.Title.IndexOf(" from ", StringComparison.Ordinal) + " from ".Length)..])
    {
        Busy = source.IsDone ? string.Empty : "Asking",
        Value = !source.IsDone ? string.Empty : source.Outcome is CheckOutcome.CouldNotCheck or CheckOutcome.NotRun ? "No answer" : source.Found is > 0 and var n ? Words.Count(n, "update") : "Up to date",
        Tone = !source.IsDone ? Tone.Quiet : source.Outcome is CheckOutcome.CouldNotCheck or CheckOutcome.NotRun ? Tone.Wait : Tone.Good
    };

    /// <summary>On the page of something that is on or off.</summary>
    public static void AddSwitch(this List<Group> groups, bool isOn, Func<Task> turn) => groups.Add(new Group(string.Empty, [new Row("on", TurnedOn) { Switch = new RowSwitch(isOn, turn) }]));

    public const string TurnedOn = "Turned on";

    public static Row Fact(string title, string value, Tone tone = Tone.Quiet) => new(title, title) { Value = value, Tone = tone };

    /// <summary>Opens a page on the internet. Says so when that is not possible.</summary>
    public static Row Web(this Shell shell, string id, string title, string url, string value = "", Tone tone = Tone.Quiet) => new(id, title)
    {
        Value = value, Tone = tone,
        Outside = () =>
        {
            if (!ShellLauncher.OpenHttpsUrl(url, out var error)) shell.Notify(error ?? "This page could not be opened.", ToastSeverity.Info);
        }
    };

    /// <summary>The known holes one by one, those used in attacks first. A click opens the public record about it.</summary>
    public static void AddHoles(this List<Group> groups, Shell shell, VulnerabilityAdvisoryMatch hole) =>
        groups.AddGroup("Known vulnerabilities", (hole.CveIds.Count == 0 && RecordOf(hole.AdvisoryId) is not null ? [new TodoThing(hole.AdvisoryId)] : TodoThings.Of(hole)).Select(h => RecordOf(h.Name) is { } record
            ? shell.Web(h.Name, h.Name, record, h.Detail, h.Detail.Length > 0 ? Tone.Bad : Tone.Quiet)
            : new Row(h.Name, h.Name) { Value = h.Detail }), detail: hole.CveIds.Count > 1 ? $"{hole.CveIds.Count}" : string.Empty);

    private static string? RecordOf(string id) =>
        id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase) ? $"https://www.cve.org/CVERecord?id={Uri.EscapeDataString(id)}"
        : id.StartsWith("GHSA-", StringComparison.OrdinalIgnoreCase) ? $"https://github.com/advisories/{Uri.EscapeDataString(id)}" : null;

    /// <summary>Some lists of a page, to show them where the problem is.</summary>
    public static Page Only(this Page page, params string[] headings) => new() { Kind = PageKind.One, Title = page.Title, Buttons = page.Buttons, Groups = [.. page.Groups.Where(g => !g.IsSwitch && headings.Contains(g.Heading, StringComparer.Ordinal))] };

    public static Page WithoutButtons(this Page page) => new() { Kind = page.Kind, Title = page.Title, Groups = [.. page.Groups.Where(g => !g.IsSwitch)] };

    /// <summary>The things of a problem that no part of the app has rows for.</summary>
    public static Row RowOf(TodoThing thing, int index) => thing.Detail.Length > 40 ? new Row($"{index}", thing.Name) { Note = thing.Detail } : new Row($"{index}", thing.Name) { Value = thing.Detail };

    /// <summary>Opens a folder of this PC in Explorer. Says so when that is not possible.</summary>
    public static Row Folder(this Shell shell, string id, string title, string folder) => new(id, title)
    {
        Outside = () =>
        {
            if (!ShellLauncher.OpenLocalPath(folder, folder, mustBeDirectory: true, out var error)) shell.Notify(error ?? "This folder could not be opened.", ToastSeverity.Warning);
        }
    };

    /// <summary>At the end of a page, for those who want to know. Hidden when the settings say so.</summary>
    public static void AddTechnical(this List<Group> groups, Shell shell, IEnumerable<Row> rows)
    {
        if (shell.ShowsTechnicalDetails()) groups.AddGroup("Technical details", rows);
    }

    /// <summary>What an empty list says. "None" is only said when the check behind it finished.</summary>
    /// <param name="fact">The value of the scan, such as "HardwareInfo.Gpus".</param>
    public static TextRow Empty(DeviceScanSnapshot? scan, string fact, string text) =>
        new("none", scan is null or { Coverage.Checks.Count: 0 } ? "Not looked yet." : scan.Coverage.WhyUnknown(fact) is { } why ? $"This could not be fully checked. {why}" : text);

    /// <summary>"Today", "3 days ago" or the date.</summary>
    public static string Ago(DateTimeOffset time) => (DateTime.Now.Date - time.LocalDateTime.Date).Days switch
    {
        <= 0 => "Today",
        1 => "Yesterday",
        < 7 and var days => $"{days} days ago",
        _ => time.LocalDateTime.ToString(time.LocalDateTime.Year == DateTime.Now.Year ? "MMMM d" : "MMMM d, yyyy", System.Globalization.CultureInfo.InvariantCulture)
    };

    public static Tone ToneOf(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => Tone.Good,
        HealthStatus.AttentionRequired => Tone.Wait,
        HealthStatus.Critical => Tone.Bad,
        _ => Tone.Quiet
    };

    /// <summary>For something that was solved or removed while its page was open.</summary>
    public static Page Gone(string title) => new() { Kind = PageKind.One, Icon = PageIcon.Protected, Title = title };
}
