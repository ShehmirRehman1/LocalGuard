using System.Globalization;

namespace LocalGuard.Platform.Windows;

/// <summary>Windows writes a date as "20240517000000.000000-000". Only the day counts, and it must not move with the time zone of this PC.</summary>
internal static class WmiDate
{
    private const int FirstRealYear = 2000; // Intel writes the day of its founding, 18 July 1968, others the first day a PC can count
    private static readonly DateTime[] MadeUp = [new(2006, 6, 20, 0, 0, 0, DateTimeKind.Unspecified), new(2006, 6, 21, 0, 0, 0, DateTimeKind.Unspecified)]; // Windows dates its own drivers back, so that the maker's win

    /// <summary>For example "2024-05-17", or nothing when Windows gave no date.</summary>
    public static string Day(string? raw) => Read(raw) is { } day ? day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : string.Empty;

    /// <summary>Both are unknown when the maker did not write the real day into the driver.</summary>
    public static (string Day, double? AgeYears) OfDriver(string? raw, DateTime nowUtc) =>
        Read(raw) is { Year: >= FirstRealYear } day && !MadeUp.Contains(day) ? (Day(raw), Math.Round((nowUtc - day).TotalDays / 365.25, 1)) : (string.Empty, null);

    private static DateTime? Read(string? raw) =>
        raw is { Length: >= 8 } && DateTime.TryParseExact(raw[..8], "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day) ? day : null;
}
