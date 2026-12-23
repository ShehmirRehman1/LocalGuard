using System.Text;
using LocalGuard.Core.Coverage;

namespace LocalGuard.Core.Reports;

/// <summary>The part of the web page that says what was checked, what was not, and why.</summary>
internal static class HtmlCoverageSection
{
    public static void Write(StringBuilder html, ReportData data)
    {
        var coverage = data.Scan.Coverage;
        html.AppendLine("<section id=\"coverage\" class=\"section\">");
        html.AppendLine("<div class=\"sec-head\"><h2>What Was Checked</h2><span class=\"muted\">Read this first. The rest of the report is only as good as these checks</span></div>");
        html.AppendLine($"<div class=\"card coverage{(coverage.IsComplete ? " complete" : string.Empty)}\"><h3>{Enc(coverage.Headline)}</h3>");
        WriteList(html, "Could not be checked", CoverageText.Gaps(coverage));
        WriteList(html, "Left out on purpose", CoverageText.Skipped(coverage));
        html.AppendLine("</div>");

        if (coverage.Checks.Count > 0)
        {
            html.AppendLine($"<div class=\"card\"><details class=\"tech-details\"><summary>All {coverage.Checks.Count} checks and their results</summary><table><thead><tr><th>Check</th><th>Result</th><th>Details</th><th>Items</th><th>Time</th></tr></thead><tbody>");
            foreach (var area in coverage.Checks.GroupBy(c => c.Area, StringComparer.Ordinal))
            {
                html.AppendLine($"<tr><th colspan=\"5\">{Enc(area.Key)}</th></tr>");
                foreach (var check in area)
                {
                    html.AppendLine($"<tr><td>{Enc(check.Title)}</td><td><span class=\"pill {Tone(check.Outcome)}\">{Enc(CoverageText.Label(check.Outcome))}</span></td><td>{Enc($"{check.Reason} {check.Limit}".Trim())}</td><td>{check.Items}</td><td class=\"mono\">{check.DurationMs} ms</td></tr>");
                }
            }

            html.AppendLine("</tbody></table></details></div>");
        }

        html.AppendLine("<div class=\"card\">");
        WriteList(html, "Limits of these checks", CoverageText.Limits(coverage));
        WriteList(html, "What LocalGuard never checks", ScanCheckCatalog.NeverChecked);
        WriteList(html, "Internet servers contacted", CoverageText.Contacts(data.Scan));
        WriteList(html, "Privacy", [data.Privacy.Describe()]);
        html.AppendLine("</div></section>");
    }

    private static void WriteList(StringBuilder html, string title, IEnumerable<string> lines)
    {
        var found = lines.ToList();
        if (found.Count == 0) return;
        html.Append("<p><strong>").Append(Enc(title)).Append("</strong></p><ul class=\"lines\">");
        foreach (var line in found) html.Append("<li>").Append(Enc(line)).Append("</li>");
        html.AppendLine("</ul>");
    }

    private static string Tone(CheckOutcome outcome) => outcome switch
    {
        CheckOutcome.Ok => "tone-ok",
        CheckOutcome.Problem or CheckOutcome.Partial or CheckOutcome.CouldNotCheck or CheckOutcome.NotRun => "tone-warn",
        CheckOutcome.InfoOnly => "tone-info",
        _ => "tone-neutral"
    };

    private static string Enc(string? value) => HtmlDataTree.Encode(value);
}
