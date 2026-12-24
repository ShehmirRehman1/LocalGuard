using System.Text.Json;
using System.Text.Json.Nodes;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Updates;

namespace LocalGuard.Core.Reports;

/// <summary>
/// The complete report. It holds the whole scan, not a selection, so a value that is added to a scan is in the report without
/// anybody having to remember it. An AI that gets this file can also guide a person through the app, because the guide is in it.
/// </summary>
public static class FullReport
{
    public const string Format = "localguard.report.v4";

    // Windows repairs write thousands of lines about their progress, which would push the useful parts out of an AI's memory
    private const int MostDetails = 500;

    public static JsonObject Build(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var scan = data.Scan;
        return new JsonObject
        {
            ["about"] = new JsonObject
            {
                ["format"] = Format,
                ["madeBy"] = $"LocalGuard {AppVersionInfo.CurrentVersion}",
                ["madeUtc"] = DateTimeOffset.UtcNow,
                ["scannedUtc"] = scan.TimestampUtc,
                ["privacy"] = data.Privacy.Describe(),
                ["howToRead"] = "Start with howToHelp and todo. The parts below scan are the raw data. null means that LocalGuard does not know the value or that this PC does not have it, never zero or fine. The results of the checks under coverage say which. The log on the PC has every step."
            },
            ["howToHelp"] = AiGuide.HowToHelp(),
            ["summary"] = new JsonObject
            {
                ["verdict"] = DeviceReportBuilder.Verdict(scan),
                ["healthScore"] = DeviceReportBuilder.ComputeHealthScore(scan),
                ["healthScoreBasis"] = DeviceReportBuilder.DescribeScoreBasis(scan)
            },
            ["todo"] = AiGuide.Todo(data),
            ["updateDecisions"] = AiGuide.UpdateDecisions(data),
            ["coverage"] = AiGuide.Coverage(scan),
            ["appGuide"] = AiGuide.Pages(),
            ["scan"] = JsonSerializer.SerializeToNode(scan, ReportData.JsonOptions),
            ["changesSincePreviousScan"] = JsonSerializer.SerializeToNode(data.Changes, ReportData.JsonOptions),
            ["changesMadeWithLocalGuard"] = DescribeActions(data)
        };
    }

    private static JsonNode? DescribeActions(ReportData data)
    {
        var actions = JsonSerializer.SerializeToNode(data.Actions, ReportData.JsonOptions);
        foreach (var action in actions?.AsArray() ?? [])
        {
            if (action?["details"]?.ToString() is { Length: > MostDetails } details)
                action["details"] = $"{details[..MostDetails]} … {details.Length - MostDetails} more characters. {ScreenNames.Activity} → {TabNames.DoneByLocalGuard} shows the newest changes in full.";
        }

        return actions;
    }
}
