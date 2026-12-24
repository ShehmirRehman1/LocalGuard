using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

public static class DeviceReportBuilder
{
    /// <summary>Counts only problems that were found. What could not be checked is shown next to the score instead of guessed.</summary>
    public static int ComputeHealthScore(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var weakProtections = snapshot.SecurityPosture.Checks.Count(c => c.Status is HealthStatus.AttentionRequired or HealthStatus.Critical);
        var pendingCount = snapshot.Updates.PendingUpdates.Count;

        var score = 100;
        score -= Math.Min(35, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Critical) * 15);
        score -= Math.Min(16, snapshot.Findings.Count(f => f.Severity == FindingSeverity.High) * 3);
        score -= Math.Min(8, snapshot.Findings.Count(f => f.Severity == FindingSeverity.Medium) * 2);
        score -= Math.Min(24, weakProtections * 6);
        if (snapshot.OsInfo.PendingReboot == true) score -= 4;
        if (pendingCount > 0) score -= Math.Min(10, 3 + (pendingCount / 8));
        return Math.Clamp(score, 20, 100);
    }

    /// <summary>Says how much of the PC the score is based on.</summary>
    public static string DescribeScoreBasis(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var coverage = snapshot.Coverage;
        return coverage.Checks.Count == 0
            ? "It is not known how many checks this score is based on."
            : coverage.IsComplete
                ? $"Based on all {coverage.Expected} checks."
                : $"Based on {coverage.Answered} of {coverage.Expected} checks. The rest could not be fully done and is not part of the score.";
    }

    /// <summary>One sentence about the whole PC. "Healthy" is only said when every check gave an answer.</summary>
    public static string Verdict(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return snapshot.OverallStatus switch
        {
            HealthStatus.Healthy => snapshot.Coverage.IsComplete ? "Healthy. Nothing is urgent." : "Nothing urgent in what could be checked.",
            HealthStatus.Critical => "Something needs attention now.",
            HealthStatus.AttentionRequired => "Some things need attention.",
            _ => "Not enough was checked to judge this PC."
        };
    }

    public static int CountOsUpdates(DeviceScanSnapshot snapshot) =>
        snapshot.Updates.PendingUpdates.Count(u =>
            u.Source.Contains("Windows", StringComparison.OrdinalIgnoreCase) ||
            u.Source.Contains("Defender", StringComparison.OrdinalIgnoreCase));

    public static string ToPlainHealthLabel(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => "Healthy",
        HealthStatus.AttentionRequired => "Attention",
        HealthStatus.Critical => "Critical",
        _ => "Unknown"
    };

    public static string FormatUptime(TimeSpan? uptime) => uptime is { } u
        ? u.TotalDays >= 1 ? $"{(int)u.TotalDays}d {u.Hours}h {u.Minutes}m" : $"{u.Hours}h {u.Minutes}m"
        : "Not measured";

    public static string FormatCompactDiskTelemetry(DiskHealthInfo disk)
    {
        var parts = new List<string>(5);
        if (disk.IsLogicalVolume)
        {
            parts.Add($"{disk.FreeSpaceGb:F1} / {disk.TotalSizeGb:F1} GB free");
        }
        else if (disk.TotalSizeGb > 0)
        {
            parts.Add($"{disk.TotalSizeGb:F1} GB");
        }

        if (disk.WearPercent.HasValue) parts.Add($"{disk.WearPercent.Value}% wear");
        if (disk.TemperatureCelsius.HasValue) parts.Add($"{disk.TemperatureCelsius.Value} °C");
        if (disk.PowerOnHours.HasValue) parts.Add($"{disk.PowerOnHours.Value:N0}h");
        if ((disk.ReadErrorsUncorrected ?? 0) + (disk.WriteErrorsUncorrected ?? 0) is > 0 and var errors) parts.Add($"{errors} err");
        return parts.Count > 0 ? string.Join(" · ", parts) : disk.CapacityDisplay;
    }
}
