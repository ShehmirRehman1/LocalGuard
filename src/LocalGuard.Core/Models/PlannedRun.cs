using System.Globalization;

namespace LocalGuard.Core.Models;

/// <summary>A time at which Windows starts LocalGuard by itself.</summary>
/// <param name="Installs">True for updates, false for a scan that only looks.</param>
/// <param name="Day">Null means every day.</param>
/// <param name="Time">In 24 hours, such as 10:00.</param>
public sealed record PlannedRun(bool Installs, DayOfWeek? Day, string Time)
{
    /// <summary>The short text the administrator helper reads, such as WEEKLY:SUN@10:00.</summary>
    public string ToSpec() => $"{(Day is { } day ? $"WEEKLY:{day.ToString()[..3].ToUpperInvariant()}" : "DAILY")}@{Time}";

    public string When => $"{(Day is { } day ? $"every {day}" : "every day")} at {Time}";

    public string Describe() => string.Create(CultureInfo.InvariantCulture, $"{(Installs ? "Updates" : "Scans")} {When}");
}
