using System.Globalization;
using LocalGuard.Core.Abstractions;

namespace LocalGuard.App.Converters;

/// <summary>Times and abilities, worded the same on every page.</summary>
public static class Details
{
    private const string DayAndMonth = "MMM d";
    private const string FullDay = "MMM d, yyyy";

    /// <summary>"Today, 20:14". Months are in the language of this app, the clock is the one of this PC.</summary>
    public static string When(DateTimeOffset time)
    {
        var local = time.LocalDateTime;
        var day = (DateTime.Now.Date - local.Date).Days switch { 0 => "Today", 1 => "Yesterday", _ => NameOf(local) };
        return $"{day}, {Clock(local)}";
    }

    /// <summary>A time that is still to come.</summary>
    public static string Next(DateTime time)
    {
        var day = (time.Date - DateTime.Now.Date).Days switch { 0 => "Today", 1 => "Tomorrow", _ => NameOf(time) };
        return $"{day}, {Clock(time)}";
    }

    public static string Clock(DateTime time) => time.ToString("t", CultureInfo.CurrentCulture);

    private static string NameOf(DateTime day) => day.ToString(day.Year == DateTime.Now.Year ? DayAndMonth : FullDay, CultureInfo.InvariantCulture);

    public static string Day(DateTimeOffset time) => time.LocalDateTime.ToString(FullDay, CultureInfo.InvariantCulture);

    /// <summary>A date that was read as 2026-12-24. Everything else stays as it is.</summary>
    public static string Day(string date) =>
        DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day) ? day.ToString(FullDay, CultureInfo.InvariantCulture) : date;

    /// <summary>The day in the maker's own country. A release at midnight there is not a day earlier here.</summary>
    public static string ReleaseDay(DateTimeOffset time) => time.UtcDateTime.ToString(FullDay, CultureInfo.InvariantCulture);

    /// <summary>For a day that is near, such as "Dec 26".</summary>
    public static string ShortDay(DateTimeOffset time) => time.LocalDateTime.ToString("MMM d", CultureInfo.InvariantCulture);

    public static string WhenExactly(DateTimeOffset time) => $"{time.LocalDateTime.ToString(DayAndMonth, CultureInfo.InvariantCulture)}, {time.LocalDateTime.ToString("T", CultureInfo.CurrentCulture)}";

    /// <summary>The drive and the last two parts of a path, which say where something is.</summary>
    public static string ShortPath(string path) => path.Split('\\') is { Length: > 4 } parts ? $@"{parts[0]}\…\{parts[^2]}\{parts[^1]}" : path;

    public static string Took(long milliseconds) => milliseconds < 1000 ? "under 1 second" : $"{(milliseconds / 1000.0).ToString("0.#", CultureInfo.CurrentCulture)} seconds";

    public static string Abilities(AdapterCapabilities capabilities)
    {
        (AdapterCapabilities Ability, string Text)[] known =
        [
            (AdapterCapabilities.Discover, "list apps"), (AdapterCapabilities.CheckOutdated, "find updates"), (AdapterCapabilities.Upgrade, "update"),
            (AdapterCapabilities.Rollback, "go back a version"), (AdapterCapabilities.Uninstall, "uninstall")
        ];
        return $"Can {string.Join(", ", known.Where(k => capabilities.HasFlag(k.Ability)).Select(k => k.Text))}";
    }
}
