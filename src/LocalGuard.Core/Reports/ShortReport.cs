using System.Text;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

/// <summary>
/// The short report as headed lists of lines. Plain text, Markdown and PDF only differ in how they print it. What is cut is said
/// in the place where it is missing.
/// </summary>
public static class ShortReport
{
    private const int MaxUpdates = 40;
    private const int MaxActions = 20;

    public sealed record Section(string Title, IReadOnlyList<string> Lines);

    public static IReadOnlyList<Section> Build(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var scan = data.Scan;
        var hardware = scan.HardwareInfo;
        var coverage = scan.Coverage;
        var sections = new List<Section>
        {
            new("Summary",
            [
                $"Checks: {coverage.Headline}",
                $"Overall: {DeviceReportBuilder.ToPlainHealthLabel(scan.OverallStatus)}, health score {DeviceReportBuilder.ComputeHealthScore(scan)} of 100. {DeviceReportBuilder.DescribeScoreBasis(scan)}",
                $"System: {DeviceReportBuilder.DescribeSystem(scan.OsInfo)}",
                $"Scanned: {scan.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}, took {scan.DurationMs / 1000.0:F1} seconds",
                $"PC: {hardware.Manufacturer} {hardware.Model}, {hardware.CpuName}, {(hardware.TotalMemoryGb is { } memory ? $"{memory:F1} GB memory" : "memory size unknown")}",
                $"Software: {scan.SoftwareInventory.Apps().Count} apps, {scan.SoftwareInventory.Overlaps.Count} listed twice",
                $"Updates: {DescribeUpdates(scan.Updates)}",
                $"Waiting restart: {scan.OsInfo.PendingReboot switch { true => "yes", false => "no", null => "unknown" }}"
            ]),
            new("Could not be checked", OrNone(CoverageText.Gaps(coverage), coverage.Checks.Count == 0 ? coverage.Headline : "Nothing. Every check gave an answer.")),
            new("Left out on purpose", OrNone(CoverageText.Skipped(coverage), "Nothing.")),
            new("Problems and advice", OrNone(scan.Findings.SelectMany(f => new[] { $"[{f.Severity}] {f.Title}. {f.PlainSummary}", $"    What to do: {f.Recommendation}" }), "No problem was found in what could be checked.")),
            new("Security settings", OrNone(scan.SecurityPosture.Checks.Select(c => $"[{DeviceReportBuilder.ToPlainHealthLabel(c.Status)}] {c.Title}: {c.PlainSummary}"), "None could be read."))
        };

        if (scan.Updates.PendingUpdates.Count > 0)
        {
            sections.Add(new("Waiting updates", Cut(scan.Updates.PendingUpdates.Select(u => $"[{SourceNames.Of(u.Source)}] {u.Name} ({u.Id}): {u.CurrentVersion} → {u.AvailableVersion}").ToList(), MaxUpdates)));
        }

        if (data.Changes is { } changes)
        {
            sections.Add(new($"Changes since {changes.PreviousTimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm}",
            [
                $"Apps: {changes.AddedApplications.Count} added, {changes.RemovedApplications.Count} removed, {changes.UpdatedApplications.Count} updated",
                $"Problems: {changes.NewFindings.Count} new, {changes.ResolvedFindings.Count} gone",
                .. changes.NotComparable.Select(n => $"Cannot be compared: {n}")
            ]));
        }

        if (scan.TrendReport.Indicators.Count > 0) sections.Add(new("Over time", [.. scan.TrendReport.Indicators.Select(t => $"{t.Metric} ({t.Direction}): {t.Detail}")]));
        sections.Add(new("Changes made with LocalGuard", OrNone(Cut(data.Actions.Select(a => $"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} {ActionNames.Of(a.Action)}, {a.Target}: {ActionNames.ResultOf(a)}").ToList(), MaxActions), "None.")));
        sections.Add(new("Limits of these checks", OrNone(CoverageText.Limits(coverage), "None.")));
        sections.Add(new("What LocalGuard never checks", ScanCheckCatalog.NeverChecked));
        sections.Add(new("Internet servers contacted", [.. CoverageText.Contacts(scan)]));
        sections.Add(new("About this report",
        [
            data.Privacy.Describe(),
            $"This is the short report. Not in it: the list of {scan.SoftwareInventory.Apps().Count} apps, {hardware.Drivers.Count} device drivers, {scan.SecurityPosture.StartupEntries.Count} startup entries{(SwitchedOff(scan, string.Empty) is { Length: > 0 } off ? $" ({off})" : string.Empty)}, {scan.SecurityPosture.BrowserExtensions.Count} browser extensions, {scan.SecurityPosture.ThirdPartyServices.Count} services, {scan.SecurityPosture.ScheduledTasks.Count} scheduled tasks and all technical details. The full report (JSON) has everything."
        ]));
        return sections;
    }

    /// <summary>Programs that stay in the list although the user switched them off.</summary>
    internal static string SwitchedOff(DeviceScanSnapshot scan, string before) => scan.SecurityPosture.StartupEntries.Count(e => e.IsSwitchedOff) is > 0 and var off ? $"{before}{off} of them switched off" : string.Empty;

    public static string ToPlainText(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var text = new StringBuilder();
        text.AppendLine($"LOCALGUARD REPORT - {data.Scan.MachineName}");
        foreach (var section in Build(data))
        {
            text.AppendLine().AppendLine($"[{section.Title.ToUpperInvariant()}]");
            foreach (var line in section.Lines) text.AppendLine(line.StartsWith(' ') ? line : $"- {line}");
        }

        return text.ToString();
    }

    public static string ToMarkdown(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var text = new StringBuilder();
        text.AppendLine($"# LocalGuard report: {EscapeMarkdown(data.Scan.MachineName)}");
        foreach (var section in Build(data))
        {
            text.AppendLine().AppendLine($"## {EscapeMarkdown(section.Title)}").AppendLine();
            foreach (var line in section.Lines) text.AppendLine(line.StartsWith(' ') ? $"  - {EscapeMarkdown(line.Trim())}" : $"- {EscapeMarkdown(line)}");
        }

        return text.ToString();
    }

    private static string DescribeUpdates(UpdateSummary updates)
    {
        if (!updates.OnlineChecksPerformed) return "not looked for, because this scan did not use the internet";
        var unanswered = updates.FailedChecks.Count > 0 ? $" No answer from {string.Join(", ", updates.FailedChecks)}." : string.Empty;
        return updates.PendingUpdates.Count == 0 ? $"none found.{unanswered}" : $"{updates.PendingUpdates.Count} waiting.{unanswered}";
    }

    private static List<string> OrNone(IEnumerable<string> lines, string none) => lines.ToList() is { Count: > 0 } found ? found : [none];

    private static List<string> Cut(List<string> lines, int max) =>
        lines.Count <= max ? lines : [.. lines.Take(max), $"… and {lines.Count - max} more. The full report lists all {lines.Count}."];

    private static string EscapeMarkdown(string value) => value
        .Replace("`", @"\`", StringComparison.Ordinal)
        .Replace("<", "&lt;", StringComparison.Ordinal)
        .Replace(">", "&gt;", StringComparison.Ordinal);
}
