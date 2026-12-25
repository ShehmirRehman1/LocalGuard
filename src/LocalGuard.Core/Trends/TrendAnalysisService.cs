using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Trends;

/// <summary>Compares the newest scan with the oldest saved one. The words are shown as they are.</summary>
public static class TrendAnalysisService
{
    private const string Worse = "Worse", Better = "Better", Same = "Same", AboutSame = "About the same";

    public static TrendReport Analyze(IReadOnlyList<DeviceScanSnapshot> snapshotsDescending)
    {
        ArgumentNullException.ThrowIfNull(snapshotsDescending);

        var report = new TrendReport { SnapshotsAnalyzed = snapshotsDescending.Count };
        if (snapshotsDescending.Count < 2)
        {
            report.Summary = "There is only one scan so far. After the next one you see here what changed.";
            return report;
        }

        var ordered = snapshotsDescending.OrderByDescending(s => s.TimestampUtc).ToList();
        var latest = ordered[0];
        var oldest = ordered[^1];

        // 1. Primary disk free space delta (include 0.0 GB full drives!)
        var latestVol = latest.HardwareInfo.Disks.FirstOrDefault(d => d.IsLogicalVolume && d.TotalSizeGb > 0);
        var oldestVol = oldest.HardwareInfo.Disks.FirstOrDefault(d =>
            !d.IsPhysicalDisk && d.Name.Equals(latestVol?.Name, StringComparison.OrdinalIgnoreCase));
        if (latestVol is not null && oldestVol is not null)
        {
            var delta = Math.Round(latestVol.FreeSpaceGb - oldestVol.FreeSpaceGb, 1);
            var dir = delta switch { <= -5.0 => Worse, >= 2.0 => Better, 0 => Same, _ => AboutSame };
            report.Indicators.Add(new TrendIndicator
            {
                Metric = $"Free space ({latestVol.Name})",
                Direction = dir,
                Status = latestVol.IsNearlyFull ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Before = $"{oldestVol.FreeSpaceGb:F1} GB", Now = $"{latestVol.FreeSpaceGb:F1} GB"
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
                Metric = $"Wear of {latestWearDisk.Name}",
                Direction = wearDelta >= 3 ? Worse : Same,
                Status = lw >= 80 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Before = $"{ow}%", Now = $"{lw}%"
            });
        }

        // 3. Battery wear trend
        if (latest.HardwareInfo.Battery is { IsPresent: true, WearPercent: double lb } &&
            oldest.HardwareInfo.Battery is { IsPresent: true, WearPercent: double ob })
        {
            var batDelta = Math.Round(lb - ob, 1);
            report.Indicators.Add(new TrendIndicator
            {
                Metric = "Battery wear",
                Direction = batDelta >= 3.0 ? Worse : Same,
                Status = lb >= 35.0 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                Before = $"{ob:F0}%", Now = $"{lb:F0}%"
            });
        }

        // 4. Crash count trend
        if (latest.Coverage.WhyUnknown("HardwareInfo.RecentCrashes") is null && oldest.Coverage.WhyUnknown("HardwareInfo.RecentCrashes") is null) AddCrashes(report, latest, oldest);

        // 5. Findings trend
        var findingDelta = latest.Findings.Count - oldest.Findings.Count;
        report.Indicators.Add(new TrendIndicator
        {
            Metric = "Problems and hints",
            Direction = findingDelta > 0 ? Worse : (findingDelta < 0 ? Better : Same),
            Status = latest.OverallStatus,
            Before = $"{oldest.Findings.Count}", Now = $"{latest.Findings.Count}"
        });

        var worse = report.Indicators.Count(i => i.Direction == Worse);
        report.Summary = worse > 0
            ? $"{Words.Count(worse, "thing is", "things are")} getting worse over {ordered.Count} scans."
            : $"Nothing got worse over {ordered.Count} scans.";

        return report;
    }

    private static void AddCrashes(TrendReport report, DeviceScanSnapshot latest, DeviceScanSnapshot oldest)
    {
        var crashDelta = latest.HardwareInfo.RecentCrashes.Count - oldest.HardwareInfo.RecentCrashes.Count;
        report.Indicators.Add(new TrendIndicator
        {
            Metric = "Crashes in 7 days",
            Direction = crashDelta > 0 ? Worse : (crashDelta < 0 ? Better : Same),
            Status = latest.HardwareInfo.RecentCrashes.Count >= 3 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
            Before = $"{oldest.HardwareInfo.RecentCrashes.Count}", Now = $"{latest.HardwareInfo.RecentCrashes.Count}"
        });
    }
}
