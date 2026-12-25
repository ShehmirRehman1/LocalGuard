using LocalGuard.App.Converters;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;

namespace LocalGuard.App.Pages;

// Every check of the last scan, with its result
public sealed partial class ActivityPages
{
    private const string Area = "activity/area/";
    private const string OneCheck = "activity/check/";
    private const string LeftOut = "activity/left-out";
    private const string Servers = "activity/servers";
    private const string Never = "activity/never";

    private ScanCoverage Coverage => _activity.Scan?.Coverage ?? new ScanCoverage();

    private static bool IsLeftOut(CheckRecord check) => check.Outcome is CheckOutcome.Skipped or CheckOutcome.NotApplicable;

    private Page ChecksPage()
    {
        if (Coverage.Checks.Count == 0) return PageParts.Gone("Nothing was checked yet");
        var open = Coverage.Gaps.ToList();
        var waiting = open.Count(ScanCheckCatalog.WaitsForPermission);
        return new Page
        {
            Kind = PageKind.Hub, Title = open.Count == 0 ? $"All {Coverage.Expected} checks are done" : $"{Coverage.Answered} of {Coverage.Expected} checks done",
            Lead = open.Count == 0 ? string.Empty : waiting == 0 ? $"{Words.Count(open.Count, "check")} could not be fully done." : waiting == 1 ? "One needs your permission." : $"{waiting} need your permission.",
            Buttons = _shell.Buttons(waiting > 0 ? new PageButton(ButtonNames.ProbeFirmware, _checkAsAdministrator) : null), Search = _checkSearch, Groups = _checkSearch.IsEmpty ? CheckGroups(open) : FoundChecks()
        };
    }

    private List<Group> CheckGroups(List<CheckRecord> open)
    {
        List<Group> groups = [];
        groups.AddGroup("Not fully checked", open.Select(c => c.Reason.Length > 0 ? new Row(c.Id, c.Title) { Note = c.Reason, Path = OneCheck + c.Id } : CheckRow(c)), Tone.Unknown);
        groups.AddGroup("Problems found", Coverage.Checks.Where(c => c.Outcome == CheckOutcome.Problem).Select(c => new Row(c.Id, c.Title) { Path = OneCheck + c.Id }), Tone.Wait);
        groups.AddGroup("Checked", Coverage.Checks.Where(c => c.IsAnswered).GroupBy(c => c.Area, StringComparer.Ordinal).Select(g => new Row(g.Key, g.Key) { Value = Words.Count(g.Count(), "check"), Path = Area + g.Key }), Tone.Good);

        List<Row> more = [];
        if (Coverage.Checks.Count(IsLeftOut) is > 0 and var left) more.Add(new Row("left", "Left out") { Value = $"{left}", Path = LeftOut });
        more.Add(new Row("servers", ButtonNames.ContactedServers) { Value = Words.Count(Coverage.NetworkContacts.Count, "address", "addresses"), Path = Servers });
        more.Add(new Row("never", ButtonNames.NeverChecked) { Path = Never });
        groups.Add(new Group(string.Empty, more));
        if (_activity.Scan is { } scan)
        {
            groups.AddGroup("This scan", [PageParts.Fact("Looked at", Details.When(scan.TimestampUtc)), PageParts.Fact("Took", Details.Took(scan.DurationMs)), PageParts.Fact("Ran as", scan.IsElevated ? "Administrator" : "Normal user")]);
        }

        return groups;
    }

    private List<Group> FoundChecks()
    {
        var found = Coverage.Checks.Where(c => _checkSearch.Finds(c.Title, c.Area, c.Reason, c.Limit, c.HowToFix, CoverageText.Label(c.Outcome))).Select(CheckRow).ToList();
        return [new Group(string.Empty, found.Count > 0 ? found : [new TextRow("none", "No check matches.")])];
    }

    private static Row CheckRow(CheckRecord check) => new(check.Id, check.Title)
    {
        Value = CoverageText.Label(check.Outcome), Path = OneCheck + check.Id,
        Tone = check.Outcome == CheckOutcome.Problem || check.IsGap ? Tone.Wait : Tone.Quiet
    };

    private Page AreaPage(string area)
    {
        var checks = Coverage.Checks.Where(c => c.IsAnswered && c.Area == area).ToList();
        if (checks.Count == 0) return PageParts.Gone("Nothing here");
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Checks, Title = area,
            Groups = [new Group(string.Empty, checks.OrderBy(c => c.Outcome == CheckOutcome.Problem ? 0 : 1).ThenBy(c => c.Title, StringComparer.OrdinalIgnoreCase).Select(CheckRow))]
        };
    }

    private Page LeftOutPage()
    {
        var left = Coverage.Checks.Where(IsLeftOut).ToList();
        if (left.Count == 0) return PageParts.Gone("Nothing was left out");
        List<Group> groups = [];
        var absent = left.Where(c => c.Reason.EndsWith(ScanCheckCatalog.IsNotInstalled, StringComparison.Ordinal)).ToList();
        groups.AddGroup("Not on this PC", absent.GroupBy(c => c.Reason[..^ScanCheckCatalog.IsNotInstalled.Length], StringComparer.OrdinalIgnoreCase).OrderBy(g => g.Key, StringComparer.CurrentCultureIgnoreCase).Select(g => new Row(g.Key, g.Key) { Value = Words.Count(g.Count(), "check") }));
        groups.AddGroup(string.Empty, left.Except(absent).OrderBy(c => c.Reason, StringComparer.Ordinal).Select(c => new Row(c.Id, c.Title) { Note = c.Reason.Length > 0 ? c.Reason : "No reason was given." }));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.List, Title = "Left out",
            Groups = groups
        };
    }

    private Page CheckPage(string id)
    {
        if (Coverage.Checks.FirstOrDefault(c => c.Id == id) is not { } check) return PageParts.Gone("This check is no longer there");
        List<Group> groups = [];
        groups.AddGroup("What was found", new[] { check.Reason }.Where(t => t.Length > 0).Select(t => new TextRow("reason", t)));
        groups.AddGroup("Problems", _problems().Where(p => ScanCheckCatalog.ForRule(p.Id)?.Id == id).Select(p => new Row(p.Id, p.Title) { Icon = HomePages.IconOf(p.Icon), Path = HomePages.PathOf(p) }), Tone.Wait);
        if (!check.IsAnswered && check.HowToFix.Length > 0 && !ScanCheckCatalog.WaitsForPermission(check)) groups.Add(new Group("What helps", [new TextRow("fix", check.HowToFix)]));
        if (check.Limit.Length > 0) groups.Add(new Group("What it does not see", [new TextRow("limit", check.Limit)]));

        List<Row> facts = [];
        var read = _activity.Scan is { } scan ? ReadThings.Of(check, scan) : [];
        if (check.Items is { } items && read.Count == 0) facts.Add(PageParts.Fact("Things read", $"{items}"));
        if (check.Problems > 0 && !groups.Exists(g => g.Heading == "Problems")) facts.Add(PageParts.Fact("Problems", $"{check.Problems}", Tone.Wait));
        if (check.IsAnswered || check.IsGap) facts.Add(PageParts.Fact("Took", Details.Took(check.DurationMs)));
        groups.AddGroup(string.Empty, facts);
        groups.AddGroup("What was read", read.Select(PageParts.RowOf), detail: $"{read.Count}");
        groups.AddTechnical(_shell, check.Errors.Select((e, i) => new TextRow($"{i}", e)));
        return new Page
        {
            Kind = PageKind.One, Icon = check.Outcome == CheckOutcome.Problem || check.IsGap ? PageIcon.Warning : IsLeftOut(check) ? PageIcon.List : PageIcon.Checks, Title = check.Title, Lead = $"{CoverageText.Label(check.Outcome)}.", Groups = groups,
            Buttons = _shell.Buttons(ScanCheckCatalog.WaitsForPermission(check) ? new PageButton(ButtonNames.ProbeFirmware, _checkAsAdministrator) : null)
        };
    }

    private Page ServersPage()
    {
        List<Group> groups = [];
        foreach (var purpose in Coverage.NetworkContacts.GroupBy(c => c.Purpose, StringComparer.Ordinal))
        {
            groups.AddGroup(purpose.Key, purpose.Select(c => new Row(c.Host, c.Host) { Value = $"{Words.Count(c.Requests, "request")}{(c.Failed > 0 ? $", {c.Failed} failed" : string.Empty)}", Tone = c.Failed > 0 ? Tone.Wait : Tone.Quiet }));
        }

        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", Coverage.Checks.Count > 0 ? "None." : "Not looked yet.")]));
        if (_activity.Scan?.Updates.OnlineChecksPerformed == true) groups.Add(new Group("Not listed", [new TextRow("others", "Servers that Windows Update, WinGet, npm and others contacted themselves.")]));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Web, Title = ButtonNames.ContactedServers, Groups = groups };
    }

    private static Page NeverPage() => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Look, Title = ButtonNames.NeverChecked,
        Groups = [new Group(string.Empty, ScanCheckCatalog.NeverChecked.Select((text, i) => new TextRow($"{i}", text)))]
    };
}
