using System.Text.Json;
using System.Text.Json.Nodes;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Updates;

namespace LocalGuard.Core.Reports;

/// <summary>
/// The complete report. It holds the whole scan, not a selection, so a value that is added to a scan is in the report without
/// anybody having to remember it. The JSON file and the "Everything" part of the web page are both made from this tree.
/// </summary>
public static class FullReport
{
    public const string Format = "localguard.report.v3";

    public static JsonObject Build(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var scan = data.Scan;
        var coverage = scan.Coverage;
        return new JsonObject
        {
            ["about"] = new JsonObject
            {
                ["format"] = Format,
                ["madeBy"] = $"LocalGuard {AppVersionInfo.CurrentVersion}",
                ["madeUtc"] = DateTimeOffset.UtcNow,
                ["scannedUtc"] = scan.TimestampUtc,
                ["privacy"] = data.Privacy.Describe(),
                ["howToRead"] = "null means that LocalGuard does not know the value or that this PC does not have it, never zero or fine. The results of the checks under coverage say which. The log on the PC has every step."
            },
            ["coverage"] = new JsonObject
            {
                ["headline"] = coverage.Headline,
                ["couldNotCheck"] = List(CoverageText.Gaps(coverage)),
                ["skippedOnPurpose"] = List(CoverageText.Skipped(coverage)),
                ["limitsOfChecks"] = List(CoverageText.Limits(coverage)),
                ["neverChecked"] = List(ScanCheckCatalog.NeverChecked),
                ["internetServersContacted"] = List(CoverageText.Contacts(scan))
            },
            ["summary"] = new JsonObject
            {
                ["healthScore"] = DeviceReportBuilder.ComputeHealthScore(scan),
                ["healthScoreBasis"] = DeviceReportBuilder.DescribeScoreBasis(scan),
                ["recommendedSteps"] = JsonSerializer.SerializeToNode(DeviceReportBuilder.BuildRecommendedSteps(scan), ReportData.JsonOptions)
            },
            ["scan"] = JsonSerializer.SerializeToNode(scan, ReportData.JsonOptions),
            ["changesSincePreviousScan"] = JsonSerializer.SerializeToNode(data.Changes, ReportData.JsonOptions),
            ["changesMadeWithLocalGuard"] = JsonSerializer.SerializeToNode(data.Actions, ReportData.JsonOptions)
        };
    }

    private static JsonArray List(IEnumerable<string> lines) => [.. lines.Select(line => (JsonNode)line)];
}
