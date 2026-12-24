using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Trends;

public static class TrendAnalysisService
{
    public static TrendReport Analyze(IReadOnlyList<DeviceScanSnapshot> snapshotsDescending)
    {
        ArgumentNullException.ThrowIfNull(snapshotsDescending);

        var report = new TrendReport { SnapshotsAnalyzed = snapshotsDescending.Count };
        if (snapshotsDescending.Count < 2)
        {
            report.Summary = "Need at least 2 saved scans to compute historical device trends.";
            return report;
        }

        var ordered = snapshotsDescending.OrderByDescending(s => s.TimestampUtc).ToList();
        var latest = ordered[0];
        var oldest = ordered[^1];

        // 1. Primary disk free space delta (include 0.0 GB full drives!)
        var latestVol = latest.HardwareInfo.Disks.FirstOrDefault(d => d.IsLogicalVolume && d.TotalSizeGb > 0)
                        ?? latest.HardwareInfo.Disks.FirstOrDefault(d => !d.IsPhysicalDisk && d.TotalSizeGb > 0);
        var oldestVol = oldest.HardwareInfo.Disks.FirstOrDefault(d =>
            !d.IsPhysicalDisk && d.Name.Equals(latestVol?.Name, StringComparison.OrdinalIgnoreCase));
        if (latestVol is not null && oldestVol is not null)
        {
            var delta = Math.Round(latestVol.FreeSpaceGb - oldestVol.FreeSpaceGb, 1);
            var dir = delta switch { <= -5.0 => "Degrading", >= 2.0 => "Improving", _ => "Stable" };
            report.Indicators.Add(new TrendIndicator
            {
                Metric = $"Free space ({latestVol.Name})",
                Direction = dir,
                Status = delta <= -15.0 || latestVol.FreeSpacePercent < 10.0 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Detail = $"{oldestVol.FreeSpaceGb:F1} GB -> {latestVol.FreeSpaceGb:F1} GB ({(delta >= 0 ? "+" : "")}{delta:F1} GB across {ordered.Count} scans)"
            });
        }

        // 2. SSD wear delta
        var latestWearDisk = latest.HardwareInfo.Disks.FirstOrDefault(d => d.WearPercent.HasValue);
        var oldestWearDisk = oldest.HardwareInfo.Disks.FirstOrDefault(d => d.Name.Equals(latestWearDisk?.Name, StringComparison.OrdinalIgnoreCase) && d.WearPercent.HasValue);
        if (latestWearDisk?.WearPercent is int lw && oldestWearDisk?.WearPercent is int ow)
        {
            var wearDelta = lw - ow;
            report.Indicators.Add(new TrendIndicator
            {
                Metric = $"SSD Wear ({latestWearDisk.Name})",
                Direction = wearDelta >= 3 ? "Degrading" : "Stable",
                Status = lw >= 80 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Detail = $"{ow}% -> {lw}% ({(wearDelta >= 0 ? "+" : "")}{wearDelta}%)"
            });
        }

        // 3. Battery wear trend
        if (latest.HardwareInfo.Battery is { IsPresent: true, WearPercent: double lb } &&
            oldest.HardwareInfo.Battery is { IsPresent: true, WearPercent: double ob })
        {
            var batDelta = Math.Round(lb - ob, 1);
            report.Indicators.Add(new TrendIndicator
            {
                Metric = "Battery Wear",
                Direction = batDelta >= 3.0 ? "Degrading" : "Stable",
                Status = lb >= 35.0 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Detail = $"{ob:F1}% -> {lb:F1}% ({(batDelta >= 0 ? "+" : "")}{batDelta:F1}%)"
            });
        }

        // 4. Crash count trend
        if (latest.Coverage.WhyUnknown("HardwareInfo.RecentCrashes") is null && oldest.Coverage.WhyUnknown("HardwareInfo.RecentCrashes") is null) AddCrashes(report, latest, oldest);

        // 5. Findings trend
        var findingDelta = latest.Findings.Count - oldest.Findings.Count;
        report.Indicators.Add(new TrendIndicator
        {
            Metric = "Open Findings",
            Direction = findingDelta > 0 ? "Degrading" : (findingDelta < 0 ? "Improving" : "Stable"),
            Status = latest.OverallStatus,
            Detail = $"{oldest.Findings.Count} -> {latest.Findings.Count} findings"
        });

        var degradingCount = report.Indicators.Count(i => i.Direction == "Degrading");
        report.Summary = degradingCount > 0
            ? $"{Words.Count(degradingCount, "thing is", "things are")} getting worse over {ordered.Count} scans."
            : $"Device health trends look stable or improving across {ordered.Count} scans.";

        return report;
    }

    private static void AddCrashes(TrendReport report, DeviceScanSnapshot latest, DeviceScanSnapshot oldest)
    {
        var crashDelta = latest.HardwareInfo.RecentCrashes.Count - oldest.HardwareInfo.RecentCrashes.Count;
        report.Indicators.Add(new TrendIndicator
        {
            Metric = "7-Day Crash Events",
            Direction = crashDelta > 0 ? "Degrading" : (crashDelta < 0 ? "Improving" : "Stable"),
            Status = latest.HardwareInfo.RecentCrashes.Count >= 3 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
            Detail = $"{oldest.HardwareInfo.RecentCrashes.Count} -> {latest.HardwareInfo.RecentCrashes.Count} events"
        });
    }
}
