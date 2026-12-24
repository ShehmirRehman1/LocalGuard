using System.Text.Json;
using System.Text.Json.Nodes;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

/// <summary>The short report to paste into an AI chat: what to do, how the app works and what is known about the PC, without the raw data.</summary>
public static class AiBrief
{
    public const string Format = "localguard.ai-brief.v3";
    private const int MostUpdates = 40;
    private const int MostChanges = 10;

    // An AI reads it as well without the line breaks, and it takes a third less space in a chat
    private static readonly JsonSerializerOptions Compact = new(ReportData.JsonOptions) { WriteIndented = false };

    public static JsonObject Build(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var scan = data.Scan;
        return new JsonObject
        {
            ["format"] = Format,
            ["scannedLocalTime"] = scan.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
            ["privacy"] = data.Privacy.Describe(),
            ["howToHelp"] = AiGuide.HowToHelp(),
            ["thisPc"] = DescribePc(scan),
            ["todo"] = AiGuide.Todo(data),
            ["updateDecisions"] = AiGuide.UpdateDecisions(data, MostUpdates),
            ["coverage"] = AiGuide.Coverage(scan),
            ["changesMadeWithLocalGuard"] = AiGuide.List(data.Actions.Take(MostChanges).Select(a => $"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} {ActionNames.Of(a.Action)}, {a.Target}: {ActionNames.ResultOf(a)}")),
            ["appGuide"] = AiGuide.Pages(),
            ["leftOut"] = AiGuide.List(DescribeLeftOut(data))
        };
    }

    public static string ToPrompt(ReportData data) => $"""
        LocalGuard checked my Windows PC. This is its report, together with a guide to the app.
        Tell me how my PC is doing and what I should do first. Then help me do it. Follow the rules in howToHelp.

        ```json
        {Build(data).ToJsonString(Compact)}
        ```
        """;

    private static JsonObject DescribePc(DeviceScanSnapshot scan) => new()
    {
        ["verdict"] = DeviceReportBuilder.Verdict(scan),
        ["healthScore"] = DeviceReportBuilder.ComputeHealthScore(scan),
        ["healthScoreBasis"] = DeviceReportBuilder.DescribeScoreBasis(scan),
        ["windows"] = DeviceReportBuilder.DescribeSystem(scan.OsInfo),
        ["runningSince"] = DeviceReportBuilder.FormatUptime(scan.OsInfo.Uptime),
        ["waitsForRestart"] = scan.OsInfo.PendingReboot,
        ["model"] = $"{scan.HardwareInfo.Manufacturer} {scan.HardwareInfo.Model}".Trim(),
        ["processor"] = scan.HardwareInfo.CpuName,
        ["memoryGb"] = scan.HardwareInfo.TotalMemoryGb,
        ["drives"] = AiGuide.List(scan.HardwareInfo.Disks.Select(d => $"{d.Name}: {DeviceReportBuilder.FormatCompactDiskTelemetry(d)} ({DeviceReportBuilder.ToPlainHealthLabel(d.Status)})")),
        ["installedApps"] = scan.SoftwareInventory.Apps().Count,
        ["packageManagers"] = string.Join(", ", scan.SoftwareInventory.DetectedManagers),
        ["spaceThatCanBeFreedMb"] = Math.Round(scan.Diagnostics.TotalReclaimableCacheMb),
        ["restorePoints"] = scan.RecoveryInfo.RestorePoints?.Count,
        ["scheduledRuns"] = scan.RecoveryInfo.DescribePlannedRuns(),
        ["protectionsThatAreFine"] = string.Join(", ", scan.SecurityPosture.Checks.Where(c => c.Status == HealthStatus.Healthy).Select(c => c.Title))
    };

    private static IEnumerable<string> DescribeLeftOut(ReportData data)
    {
        var scan = data.Scan;
        yield return $"This is the short report. {AppGuide.LinkTo("SaveEverythingForAi")} saves everything.";
        if (data.Actions.Count > MostChanges) yield return $"{data.Actions.Count - MostChanges} of {data.Actions.Count} changes made with LocalGuard";
        (int Count, string Name)[] lists =
        [
            (scan.SoftwareInventory.Apps().Count, "installed apps"), (scan.SecurityPosture.StartupEntries.Count, "startup entries"),
            (scan.SecurityPosture.BrowserExtensions.Count, "browser extensions"), (scan.SecurityPosture.ThirdPartyServices.Count, "services"),
            (scan.SecurityPosture.NetworkListeners.Count, "programs waiting for network connections"), (scan.Network.Doors?.Count ?? 0, "open doors in the firewall"), (scan.Network.Devices?.Count ?? 0, "devices in the network"), (scan.SecurityPosture.ScheduledTasks.Count, "scheduled tasks"),
            (scan.HardwareInfo.Drivers.Count, "device drivers"), (scan.SecurityPosture.KernelDrivers.Count, "driver files"), (scan.HardwareInfo.RecentCrashes.Count, "crashes")
        ];
        foreach (var (count, name) in lists.Where(l => l.Count > 0)) yield return $"The list of {name} ({count}{(name == "startup entries" ? ShortReport.SwitchedOff(scan, ", ") : string.Empty)})";
    }
}
