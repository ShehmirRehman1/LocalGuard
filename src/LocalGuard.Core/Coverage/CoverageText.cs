using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Coverage;

/// <summary>The same sentences about coverage for every report, the app and the command line.</summary>
public static class CoverageText
{
    public static IEnumerable<string> Gaps(ScanCoverage coverage)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        return coverage.Gaps.Select(c => $"{c.Title}: {(c.Outcome == CheckOutcome.Partial ? "only partly checked. " : string.Empty)}{c.Reason} {c.HowToFix}".Trim());
    }

    public static IEnumerable<string> Skipped(ScanCoverage coverage)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        // Thirty package managers skipped for the same reason are one fact, not thirty
        return coverage.Checks.Where(c => c.Outcome == CheckOutcome.Skipped)
            .GroupBy(c => c.Reason, StringComparer.Ordinal)
            .Select(g => $"{string.Join(", ", g.Select(c => c.Title))}: {g.Key}");
    }

    public static IEnumerable<string> Limits(ScanCoverage coverage)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        return coverage.Checks.Where(c => c.Limit.Length > 0 && (c.IsAnswered || c.IsGap)).Select(c => $"{c.Title}: {c.Limit}");
    }

    /// <summary>Which internet servers LocalGuard contacted, and what it cannot know about the package managers it started.</summary>
    public static IReadOnlyList<string> Contacts(DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        var lines = scan.Coverage.NetworkContacts
            .Select(c => $"{c.Host}: {c.Purpose}, {Words.Count(c.Requests, "request")}{(c.Failed > 0 ? $", {c.Failed} without a good answer" : string.Empty)}")
            .ToList();
        if (lines.Count == 0 && scan.Coverage.Checks.Count > 0) lines.Add("LocalGuard itself contacted no internet server during this scan.");
        if (lines.Count == 0) lines.Add("Not recorded in this scan.");
        if (scan.Updates.OnlineChecksPerformed) lines.Add("Windows Update and package managers such as WinGet or npm contact their own servers when LocalGuard asks them for updates. Those are not listed here.");
        return lines;
    }

    public static string Label(CheckOutcome outcome) => outcome switch
    {
        CheckOutcome.Ok => "OK",
        CheckOutcome.Problem => "Problem found",
        CheckOutcome.InfoOnly => "Read",
        CheckOutcome.Partial => "Partly checked",
        CheckOutcome.CouldNotCheck => "Couldn't check",
        CheckOutcome.NotApplicable => "Doesn't apply",
        CheckOutcome.Skipped => "Skipped",
        _ => "Did not run"
    };
}
