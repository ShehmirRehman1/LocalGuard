using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

/// <summary>
/// Turns a scan into the list of things a person has to do, most urgent first. The web report, the AI brief and the JSON file
/// all show this one list, so they cannot give different advice.
/// </summary>
public static partial class TodoList
{
    /// <param name="plan">What LocalGuard would do with each update, or null when that is not known.</param>
    public static TodoResult Build(DeviceScanSnapshot scan, MaintenancePlan? plan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        var isDriveFailing = scan.Findings.Exists(f => f.RuleId.StartsWith("hardware.disk.critical", StringComparison.Ordinal));
        var updates = new UpdateAdvice(scan, plan);
        List<TodoItem> items =
        [
            .. FromFindings(scan, f => isDriveFailing && f.RuleId.StartsWith("hardware.disk.critical", StringComparison.Ordinal)),
            .. updates.Holes(),
            .. FromChecks(scan.SecurityPosture),
            .. FromFindings(scan, f => f.RuleId == "os.pending-reboot"),
            .. updates.Others(),
            .. ByHand(scan.Updates.Uncovered),
            .. FromFindings(scan, f => f.RuleId != "os.pending-reboot" && !f.RuleId.StartsWith("hardware.disk.critical", StringComparison.Ordinal)),
            .. Unknown(scan)
        ];

        return new TodoResult([.. items.OrderBy(i => i.Urgency)], [.. scan.Findings.Where(IsSmall)]); // OrderBy keeps the order inside each group
    }

    /// <summary>The picture for a finding, also for a small hint that is not on the list.</summary>
    public static TodoIcon IconFor(DiagnosticFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return TodoTexts.IconFor(finding.RuleId);
    }

    private static bool IsSmall(DiagnosticFinding finding) => finding.Severity < FindingSeverity.Medium && !finding.RuleId.StartsWith("advisory.", StringComparison.Ordinal);

    /// <summary>The page of Windows where a person can solve this, or null.</summary>
    public static WindowsHelp? HelpFor(SecurityCheckResult check) => TodoTexts.ForCheck(check.Id)?.InWindows;

    private static IEnumerable<TodoItem> FromChecks(SecurityPosture posture) => posture.Checks
        .Where(c => c.Status is HealthStatus.Critical or HealthStatus.AttentionRequired)
        .OrderByDescending(c => c.Status)
        .Select(check =>
        {
            var text = TodoTexts.ForCheck(check.Id);
            var place = FindingPlaces.For(check);
            var isFixable = place.Entry is not null;
            var setting = ProtectionCatalog.Find(check.ProtectionId);
            return new TodoItem
            {
                Id = $"security.{check.Id}", About = ScreenNames.Security,
                Urgency = check.Status == HealthStatus.Critical ? TodoUrgency.FixNow : TodoUrgency.FixSoon,
                Icon = text?.Icon ?? TodoIcon.Shield,
                Title = text?.Title ?? $"Fix: {check.Title}",
                Reason = text?.Reason ?? "A protection of Windows is off",
                Why = check.PlainSummary,
                Steps = isFixable ? StepsTo(place, check.Title)
                    : text?.Steps is { } steps ? steps
                    : [.. StepsTo(place, check.Title), check.RecommendedActionText ?? "Read what it says there."],
                Note = !isFixable ? text?.Note ?? string.Empty
                    : setting is not null ? $"{setting.WhatChanges} {setting.MayBreak} Undo is in the same place."
                    : $"{(check.SuggestedBrokerAction is { } action ? AppGuide.WhatHappens(action) : null)} To go back: {place.Entry!.Undo}".Trim(),
                Place = isFixable || text?.Steps is null ? place : null,
                InWindows = isFixable ? null : text?.InWindows,
                RowName = check.Title
            };
        });

    private static IEnumerable<TodoItem> FromFindings(DeviceScanSnapshot scan, Func<DiagnosticFinding, bool> isWanted) => scan.Findings
        .Where(f => !IsSmall(f) && isWanted(f) && !IsCoveredElsewhere(f, scan))
        .OrderByDescending(f => f.Severity)
        .Select(finding =>
        {
            var text = TodoTexts.ForFinding(finding.RuleId);
            var topic = FindingPlaces.For(finding, scan.SecurityPosture);
            var place = text?.Steps is null ? topic : null;
            return new TodoItem
            {
                Id = finding.RuleId, About = topic is { AppScreen: not null } ? topic.Screen : ScreenNames.ThisPc,
                Urgency = finding.Severity >= FindingSeverity.High && !IsOnlyAWarning(finding) ? TodoUrgency.FixNow : TodoUrgency.FixSoon,
                Icon = TodoTexts.IconFor(finding.RuleId), Things = TodoThings.Of(finding, scan),
                Title = text?.Title is { Length: > 0 } title ? title : finding.Title,
                Reason = text?.Reason ?? FirstSentence(finding.PlainSummary),
                Why = finding.PlainSummary,
                Steps = text?.Steps is { } steps ? steps
                    : place?.Entry is not null ? StepsTo(place, null)
                    : [.. StepsTo(place, null), text?.LastStep is { Length: > 0 } last ? last : finding.Recommendation],
                Note = text?.Note is { Length: > 0 } note ? note : place?.Entry is null ? string.Empty : finding.Recommendation,
                Place = place?.AppScreen is null ? null : place,
                InWindows = text?.InWindows
            };
        });

    // The security checks, the holes and the updates have items of their own
    private static bool IsCoveredElsewhere(DiagnosticFinding finding, DeviceScanSnapshot scan) =>
        finding.RuleId.StartsWith("advisory.", StringComparison.Ordinal) ||
        finding.RuleId is "updates.pending" or "decl.updates.high-backlog" ||
        (finding.RuleId == "decl.os.long-uptime" && scan.OsInfo.PendingReboot == true) ||
        scan.SecurityPosture.Checks.Exists(c => finding.RuleId == $"security.{c.Id}");

    // These say what to look out for. Nothing is broken yet
    private static bool IsOnlyAWarning(DiagnosticFinding finding) =>
        finding.RuleId.StartsWith("updates.compat.", StringComparison.Ordinal) || finding.RuleId.StartsWith("diagnostics.env.", StringComparison.Ordinal);

    private static IEnumerable<TodoItem> Unknown(DeviceScanSnapshot scan)
    {
        var updates = scan.Updates;
        if (!updates.OnlineChecksPerformed || updates.FailedChecks.Count > 0)
        {
            var place = GuidePlace.To(AppGuide.Get(updates.OnlineChecksPerformed ? "LookAgain" : "LookForUpdates"));
            yield return new TodoItem
            {
                Id = "updates.unknown", Urgency = TodoUrgency.NotChecked, Icon = TodoIcon.Update, Title = "Look for updates",
                Reason = updates.OnlineChecksPerformed ? "Some sources gave no answer" : "This scan did not use the internet",
                Why = updates.OnlineChecksPerformed ? $"No answer from {(updates.FailedChecks.Count == 1 ? updates.FailedChecks[0] : Words.Count(updates.FailedChecks.Count, "source"))}, so waiting updates there are unknown." : "Updates fix vulnerabilities. LocalGuard has not looked for any yet.",
                Steps = StepsTo(place, null), Note = "This only looks. It installs nothing.", Place = place, Things = [.. updates.FailedChecks.Select(s => new TodoThing(s))]
            };
        }

        var unwatched = updates.Uncovered.Where(a => a.Reason is not (UncoveredReason.UpToDate or UncoveredReason.NewerExists)).ToList();
        if (unwatched.Count > 0)
        {
            var place = new GuidePlace(ScreenNames.Apps, TabNames.NoSource);
            yield return new TodoItem
            {
                Id = "updates.unwatched", Urgency = TodoUrgency.NotChecked, Icon = TodoIcon.Update,
                Title = unwatched.Count == 1 ? "1 app is not watched for updates" : $"{unwatched.Count} apps are not watched for updates",
                Reason = "No source knows them for certain", Why = "LocalGuard cannot tell whether they are up to date.",
                Things = [.. unwatched.Select(a => new TodoThing(AppNames.Shown(a.Name), a.Version))],
                Steps = [.. StepsTo(place, null), "Look for updates in the menu of each app, often under Help."], Place = place, About = ScreenNames.Updates
            };
        }

        var gaps = scan.Coverage.Gaps.ToList();
        if (gaps.Count == 0) yield break;
        var forAdmins = gaps.Where(g => g.HowToFix == ScanCheckCatalog.AdminHint).ToList();
        var others = gaps.Except(forAdmins).Select(g => $"{g.Title}: {g.Reason} {(g.HowToFix.Length > 0 ? g.HowToFix : string.Empty)}".Trim()).ToList();
        var probe = GuidePlace.To(AppGuide.Get("ProbeFirmware"));
        yield return new TodoItem
        {
            Id = "coverage.gaps", Urgency = TodoUrgency.NotChecked, Icon = TodoIcon.List,
            Title = gaps.Count == 1 ? "1 thing is unknown" : $"{gaps.Count} things are unknown",
            Reason = forAdmins.Count > 0 ? "Windows asks for permission first" : "They could not be read",
            Why = "These were not checked, or only partly.", Things = [.. gaps.Select(g => new TodoThing(g.Title, g.Reason))],
            Steps = forAdmins.Count > 0 ? [.. StepsTo(probe, null), "Click Yes when Windows asks for permission."] : [$"Click {ButtonNames.ScanPc} in LocalGuard to try again."],
            Note = string.Join(" ", others),
            Place = forAdmins.Count > 0 ? probe : GuidePlace.To(AppGuide.Get("ScanPc"))
        };
    }

    // A newer version exists, but LocalGuard has no safe way to install it
    private static IEnumerable<TodoItem> ByHand(List<UncoveredApp> apps)
    {
        var newer = apps.Where(a => a.Reason == UncoveredReason.NewerExists).ToList();
        if (newer.Count == 0) yield break;
        yield return new TodoItem
        {
            Id = "updates.by-hand", About = ScreenNames.Updates, Urgency = TodoUrgency.FixSoon, Icon = TodoIcon.Update,
            Title = newer.Count == 1 ? $"Update {AppNames.Shown(newer[0].Name)} yourself" : $"Update {newer.Count} apps yourself",
            Reason = "LocalGuard cannot do it", Why = newer.Count == 1 ? "A newer version exists." : "Newer versions exist.",
            Things = [.. newer.Select(a => new TodoThing(AppNames.Shown(a.Name), $"{a.Version} → {a.OfferedVersion}"))], AppName = newer.Count == 1 ? newer[0].Name : null,
            Steps = ["Open the app and look for updates in its menu, often under Help.", "If there are none, get the newest version from its maker's own web page.", $"Click {ButtonNames.ScanPc} in LocalGuard to check."],
            Note = "Take it only from the maker. Other download pages sometimes add unwanted programs."
        };
    }

    /// <summary>The clicks from the side menu to the button.</summary>
    /// <summary>What a known hole means. How many there are and where is said by its title and its list.</summary>
    public static string WhyOf(VulnerabilityAdvisoryMatch hole)
    {
        ArgumentNullException.ThrowIfNull(hole);
        if (hole.IsWindowsItself || hole.CveIds.Count == 0) return hole.Summary;
        return hole.ExploitedCveIds.Count > 0 ? "Attackers already use a vulnerability in this version." : $"No known attack uses {(hole.CveIds.Count == 1 ? "it" : "them")} yet.";
    }

    /// <summary>For an app that no source has an update for.</summary>
    public static IReadOnlyList<string> StepsWithoutUpdate(VulnerabilityAdvisoryMatch hole)
    {
        ArgumentNullException.ThrowIfNull(hole);
        return [hole.Remediation.Length > 0 ? hole.Remediation : HoleFixAnnotator.FromItsMaker(hole), $"Click {ButtonNames.ScanPc} in LocalGuard to check."];
    }

    private static List<string> StepsTo(GuidePlace? place, string? row)
    {
        if (place?.AppScreen is not { } screen) return [];
        List<string> steps = [.. ClicksTo(screen, place.Tab)];
        if (row is not null && place.Entry is { IsSwitch: true } toggle) return [.. steps, $"{(toggle.Button == ButtonNames.TurnOn ? "Turn on" : "Turn off")} the switch beside {row}."];
        if (row is not null) steps.Add($"Open {row}.");
        if (place.Entry is { } entry) steps.Add(entry.IsSwitch ? $"{(entry.Button == ButtonNames.TurnOn ? "Turn on" : "Turn off")} the switch." : $"Click {entry.Button}.");
        return steps;
    }

    private static IEnumerable<string> ClicksTo(GuideScreen screen, string? tab) => tab is null ? [$"Open {screen.Name}."] : [$"Open {screen.Name}.", $"Choose {tab}."];

    /// <summary>What is left to do for somebody who is already at the place, because a button of the app leads there.</summary>
    public static IReadOnlyList<string> StepsAtThePlace(TodoItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.Place?.AppScreen is not { } screen) return item.Steps;
        var clicks = ClicksTo(screen, item.Place.Tab).ToList();
        return item.Steps.Take(clicks.Count).SequenceEqual(clicks, StringComparer.Ordinal) ? [.. item.Steps.Skip(clicks.Count)] : item.Steps;
    }

    private static string FirstSentence(string text)
    {
        var end = text.IndexOf(". ", StringComparison.Ordinal);
        return end < 0 ? text.TrimEnd('.') : text[..end];
    }
}
