using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// Known holes in installed apps, in Windows and in drivers
public sealed partial class SecurityPages
{
    private string HolesInShort() => Now.AdvisoryMatches.Count > 0 ? $"{Now.AdvisoryMatches.Count}" : Now.HoleCoverage is null ? "Not checked yet" : IsReliable(Now.HoleCoverage) ? "None known" : "Not fully checked";

    /// <summary>An empty list only means something when apps were compared with a fresh list.</summary>
    private static bool IsReliable(HoleCoverage coverage) => coverage.AppsChecked > 0 && !coverage.IsOutdated(DateTimeOffset.UtcNow);

    private Page Holes()
    {
        var (holes, coverage) = (Now.AdvisoryMatches, Now.HoleCoverage);
        List<Group> groups = [];
        groups.AddGroup("Used in attacks", holes.Index().Where(h => h.Item.ExploitedCveIds.Count > 0).Select(HoleRow), Tone.Bad, most: 6);
        groups.AddGroup("Known", holes.Index().Where(h => h.Item.ExploitedCveIds.Count == 0).OrderByDescending(h => h.Item.AttackLikelihood ?? 0).ThenByDescending(h => h.Item.Severity).Select(HoleRow), Tone.Wait, most: 6);

        List<Row> list = [new("list", "List of known holes") { Icon = PageIcon.List, Value = coverage is null ? "Not here yet" : PageParts.Ago(coverage.ListGeneratedUtc), Tone = coverage?.IsOutdated(DateTimeOffset.UtcNow) == true ? Tone.Wait : Tone.Quiet, Button = _shell.RowButton(ButtonNames.UpdateSecurityList, _security.UpdateHoleListAsync) }];
        list.Add(new Row("packages", "Developer packages") { Icon = PageIcon.Terminal, Button = _shell.RowButton(ButtonNames.CheckPackagesOnline, _security.CheckPackagesOnlineAsync) });
        groups.Add(new Group("Compared with", list) { Footer = "Check Online sends package names to osv.dev." });

        if (coverage is not null)
        {
            List<Row> covered = [PageParts.Fact("Apps", $"{coverage.AppsChecked} of {coverage.AppsTotal} checked")];
            if (coverage.Windows is { } windows) covered.Add(PageParts.Fact("Windows", windows switch { WindowsPatchState.UpToDate => "Has all fixes", WindowsPatchState.PatchesMissing => "Misses fixes", _ => "Not in the list" }, windows == WindowsPatchState.PatchesMissing ? Tone.Wait : Tone.Quiet));
            covered.Add(PageParts.Fact("Driver files", $"{coverage.DriversChecked} checked"));
            var unknown = coverage.AppsWithoutData.Count + coverage.AppsWithUnreadableVersion.Count;
            if (unknown > 0) covered.Add(new Row("unchecked", "Could not be checked") { Value = Words.Count(unknown, "app"), Path = "security/unchecked" });
            groups.Add(new Group("What was checked", covered));
        }

        groups.Add(new Group(string.Empty, [new Row("closed", "Gone in the last year") { Icon = PageIcon.Time, Value = Counted0("SecurityPosture.ClosedHoles", Now.ClosedHoles.Sum(h => h.CveIds.Count)), Path = "security/closed" }]));
        var attacked = holes.Sum(h => h.ExploitedCveIds.Count);
        return new Page
        {
            Kind = PageKind.Hub, Groups = groups, Buttons = _shell.Buttons(),
            Title = holes.Count > 0 ? $"{Words.Count(holes.Count, "app")} with known holes" : coverage is not null && IsReliable(coverage) ? "No known hole" : "Not checked yet",
            Lead = _shell.Lead(attacked > 0 ? "Attackers already use some of them." : holes.Count > 0 ? string.Empty
                : coverage is null ? "The list of known holes is not on this PC yet." : coverage.IsOutdated(DateTimeOffset.UtcNow) ? "The list is over a week old, so newer holes are missing." : $"In the {Words.Count(coverage.AppsChecked, "app")} that could be checked.")
        };
    }

    private string Counted0(string fact, int count) => _security.Scan is null ? "Not looked yet" : Counted(fact, count, "None");

    private Row HoleRow((int Index, VulnerabilityAdvisoryMatch Item) hole) => new($"{hole.Index}", hole.Item.ProductName)
    {
        Picture = _pictures.For(hole.Item.ProductName, hole.Item.PackageId ?? hole.Item.ProductName), Path = $"{Hole}{hole.Index}",
        Value = hole.Item.CveIds.Count > 0 ? Words.Count(hole.Item.CveIds.Count, "hole") : hole.Item.InstalledVersion
    };

    private Page HolePage(VulnerabilityAdvisoryMatch hole)
    {
        List<Row> facts = [PageParts.Fact("Installed", hole.InstalledVersion.Length > 0 ? hole.InstalledVersion : NotKnown)];
        if (hole.FixedInVersion is { } better) facts.Add(PageParts.Fact("Fixed in", better, Tone.Good));
        facts.Add(PageParts.HowBad(hole.Severity));
        facts.Add(PageParts.Fact("How sure", hole.Confidence.ToString()));
        if (hole.FoundUtc is { } found) facts.Add(PageParts.Fact("On this PC since", Details.Day(found)));
        List<Group> groups = [];
        var update = _security.Scan!.Updates.PendingUpdates.Find(u => hole.PackageId is { Length: > 0 } id && u.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
        var canUpdate = update is { NeedsFreshInstall: false, IsTruncated: false };
        if (!canUpdate && hole.Remediation.Length > 0) groups.Add(new Group("What to do", [new TextRow("do", hole.Remediation)]));
        if (update is not null) groups.Add(new Group("Waiting update", [new Row("update", update.Name) { Picture = _pictures.For(update.Name, update.Id), Value = update.AvailableVersion, Path = UpdatesPages.PathOf(update) }]));
        else if (hole.IsWindowsItself) groups.Add(new Group("Waiting update", [new Row("update", TabNames.Windows) { Icon = PageIcon.Update, Path = "updates/windows" }]));
        groups.Add(new Group(string.Empty, facts));
        if (hole.AttackChanceText.Length > 0) groups.Add(new Group("Attacks", [new TextRow("chance", $"{hole.AttackChanceText}.")]) { Sign = hole.ExploitedCveIds.Count > 0 ? Tone.Bad : Tone.Quiet });
        List<Row> technical = [];
        if (hole.ExploitedCveIds.Count > 0) technical.Add(new TextRow("used", $"Used in attacks: {string.Join(", ", hole.ExploitedCveIds)}"));
        if (hole.CveIds.Except(hole.ExploitedCveIds, StringComparer.OrdinalIgnoreCase).ToList() is { Count: > 0 } others) technical.Add(new TextRow("others", $"Hole numbers: {string.Join(", ", others)}"));
        technical.Add(new TextRow("source", string.Join(", ", new[] { hole.AdvisoryId, hole.Source, hole.PackageId }.Where(t => !string.IsNullOrEmpty(t)))));
        groups.AddTechnical(_shell, technical);
        return new Page { Kind = PageKind.One, Picture = _pictures.For(hole.ProductName, hole.PackageId ?? hole.ProductName), Icon = PageIcon.Danger, Title = hole.ProductName, Lead = _shell.Lead(hole.Summary), Groups = groups, Buttons = _shell.Buttons(canUpdate ? new PageButton(ButtonNames.Update, () => _update([update!])) : null) };
    }

    private Page Unchecked()
    {
        var coverage = Now.HoleCoverage ?? new HoleCoverage();
        List<Group> groups = [];
        groups.AddGroup("Not in the list", coverage.AppsWithoutData.Order(StringComparer.CurrentCultureIgnoreCase).Select((a, i) => new Row($"{i}", AppNames.Shown(a)) { Picture = _pictures.For(a, a), Path = AppsPages.PathOf(a, _security.Scan?.SoftwareInventory) }), most: 8, detail: $"{coverage.AppsWithoutData.Count}");
        groups.AddGroup("Their version could not be read", coverage.AppsWithUnreadableVersion.Order(StringComparer.CurrentCultureIgnoreCase).Select((a, i) => new Row($"{i}", AppNames.Shown(a)) { Picture = _pictures.For(a, a), Path = AppsPages.PathOf(a, _security.Scan?.SoftwareInventory) }), most: 8);
        return new Page { Kind = PageKind.Hub, Title = "Could not be checked", Groups = groups };
    }

    private Page ClosedHoles()
    {
        var closed = Now.ClosedHoles;
        if (closed.Count == 0)
        {
            var why = _security.Scan?.Coverage.WhyUnknown("SecurityPosture.ClosedHoles");
            return new Page { Kind = PageKind.One, Icon = PageIcon.Time, Title = _security.Scan is null ? "Not looked yet" : why is null ? "No hole has gone yet" : "This is not known", Lead = why ?? string.Empty };
        }

        return new Page
        {
            Kind = PageKind.Hub, Title = $"{Words.Count(closed.Sum(h => h.CveIds.Count), "hole")} gone",
            Groups = [new Group(string.Empty, closed.Select((h, i) => new Row($"{i}", h.ProductName) { Picture = _pictures.For(h.ProductName, h.ProductName), Value = $"{Words.Count(h.CveIds.Count, "hole")}, {PageParts.Ago(h.ClosedUtc)}", Path = $"{Closed}{i}" })) { Most = 10 }]
        };
    }

    private Page ClosedPage(ClosedHoleGroup closed)
    {
        List<Group> groups = [new Group(string.Empty, [PageParts.Fact("First seen", Details.Day(closed.FoundUtc)), PageParts.Fact("Gone", Details.Day(closed.ClosedUtc)), PageParts.Fact("Used in attacks", $"{closed.ExploitedCveIds.Count} of {closed.CveIds.Count}")])];
        groups.AddTechnical(_shell, [new TextRow("numbers", string.Join(", ", closed.CveIds))]);
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(closed.ProductName, closed.ProductName), Icon = PageIcon.Protected, Title = closed.ProductName, Groups = groups,
            Lead = $"{Words.Count(closed.CveIds.Count, "hole")} {(closed.Outcome == HoleOutcome.ListCorrected ? "taken back" : "closed")}. {closed.DescribeReason()}."
        };
    }
}
