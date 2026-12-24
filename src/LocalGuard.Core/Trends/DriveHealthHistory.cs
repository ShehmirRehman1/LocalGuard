using LocalGuard.Core.Guide;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Trends;

/// <summary>Turns stored drive readings into one plain statement per drive about what changed.</summary>
public static class DriveHealthHistory
{
    private const int MinDaysForWearPace = 60;
    private const int MinReadingsForUsualTemperature = 7;
    private const int HotterThanUsual = 15;
    private const int WarmEnoughToMention = 55;

    /// <summary>Recognises the same drive later without storing its serial number.</summary>
    public static string BuildDriveKey(string model, string serialNumber)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(serialNumber);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"LocalGuard drive|{model.Trim()}|{serialNumber.Trim()}")))[..24];
    }

    public static DriveHealthReading? ToReading(DiskHealthInfo disk)
    {
        ArgumentNullException.ThrowIfNull(disk);
        if (disk.DriveKey is null || disk.HealthReadUtc is not { } taken) return null;
        return new DriveHealthReading
        {
            DriveKey = disk.DriveKey,
            Name = disk.Name,
            TakenUtc = taken,
            WearPercent = disk.WearPercent,
            TemperatureCelsius = disk.TemperatureCelsius,
            PowerOnHours = disk.PowerOnHours,
            UncorrectedErrors = disk.ReadErrorsUncorrected is null && disk.WriteErrorsUncorrected is null
                ? null
                : (disk.ReadErrorsUncorrected ?? 0) + (disk.WriteErrorsUncorrected ?? 0),
            SparePercent = disk.SparePercent,
            HasDriveWarning = disk.HasDriveWarning
        };
    }

    /// <param name="readings">All readings of one drive, oldest first.</param>
    public static DriveHealthTrend Assess(IReadOnlyList<DriveHealthReading> readings)
    {
        ArgumentNullException.ThrowIfNull(readings);
        if (readings.Count == 0) throw new ArgumentException("At least one reading is needed.", nameof(readings));
        var first = readings[0];
        var latest = readings[^1];
        var (status, headline) = Judge(readings, first, latest);
        return new DriveHealthTrend
        {
            Name = latest.Name,
            Status = status,
            Headline = headline,
            Details = Describe(latest),
            ReadingCount = readings.Count,
            SinceUtc = first.TakenUtc
        };
    }

    private static (HealthStatus Status, string Headline) Judge(IReadOnlyList<DriveHealthReading> readings, DriveHealthReading first, DriveHealthReading latest)
    {
        if (latest.HasDriveWarning) return (HealthStatus.Critical, "The drive itself reports a problem. Back up your files now.");

        var firstErrors = readings.FirstOrDefault(r => r.UncorrectedErrors.HasValue);
        if (latest.UncorrectedErrors - firstErrors?.UncorrectedErrors is > 0 and var added)
        {
            return (HealthStatus.Critical, $"The drive could not read its data {Words.Count(added, "more time")} since {Day(firstErrors!.TakenUtc)}. Back up your files now.");
        }

        if (readings.Count == 1) return (HealthStatus.Healthy, $"Tracking started {Day(first.TakenUtc)}. Changes show up here after more scans.");

        if (DescribeFastWear(readings, latest) is { } fastWear) return (HealthStatus.AttentionRequired, fastWear);

        var usual = readings.SkipLast(1).Select(r => r.TemperatureCelsius).OfType<int>().Order().ToList();
        if (usual.Count >= MinReadingsForUsualTemperature &&
            latest.TemperatureCelsius is >= WarmEnoughToMention and var temperature &&
            temperature - usual[usual.Count / 2] >= HotterThanUsual)
        {
            return (HealthStatus.AttentionRequired, $"Running at {temperature} °C, but usually about {usual[usual.Count / 2]} °C. Check that the PC's fans and vents are clear.");
        }

        var firstWear = readings.FirstOrDefault(r => r.WearPercent.HasValue);
        return (HealthStatus.Healthy, latest.WearPercent > firstWear?.WearPercent
            ? $"Wear went from {firstWear.WearPercent}% to {latest.WearPercent}% since {Day(firstWear.TakenUtc)}. Nothing worrying."
            : $"No worrying change since {Day(first.TakenUtc)}.");
    }

    // Wear is a whole percentage, so a single step proves nothing; two steps over two months do
    private static string? DescribeFastWear(IReadOnlyList<DriveHealthReading> readings, DriveHealthReading latest)
    {
        var first = readings.FirstOrDefault(r => r.WearPercent.HasValue);
        if (first is null || latest.WearPercent is not { } wear) return null;
        var gained = wear - first.WearPercent!.Value;
        var days = (latest.TakenUtc - first.TakenUtc).TotalDays;
        if (gained < 2 || days < MinDaysForWearPace) return null;

        var monthsLeft = Math.Max(0, 100 - wear) / (gained / days) / 30.44;
        return monthsLeft > 24
            ? null
            : $"Wearing out fast: {first.WearPercent}% to {wear}% since {Day(first.TakenUtc)}. At this pace its rated life ends in about {Math.Max(1, Math.Round(monthsLeft)).ToString("0", CultureInfo.InvariantCulture)} months.";
    }

    private static string Describe(DriveHealthReading r)
    {
        var parts = new List<string>();
        if (r.WearPercent is { } wear) parts.Add($"{wear}% of rated life used");
        if (r.TemperatureCelsius is { } temperature) parts.Add($"{temperature} °C");
        if (r.PowerOnHours is { } hours) parts.Add($"{hours.ToString("N0", CultureInfo.InvariantCulture)} hours on");
        if (r.UncorrectedErrors is { } errors) parts.Add(errors == 1 ? "1 unreadable-data error" : $"{errors} unreadable-data errors");
        if (r.SparePercent is { } spare) parts.Add($"{spare}% spare blocks left");
        return parts.Count == 0 ? "This drive reports no health values." : string.Join(" · ", parts);
    }

    private static string Day(DateTimeOffset when) => when.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.InvariantCulture);
}
