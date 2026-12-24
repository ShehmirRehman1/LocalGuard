using System.Globalization;
using LocalGuard.Core.Abstractions;

namespace LocalGuard.App.Converters;

/// <summary>Times and abilities, worded the same on every page.</summary>
public static class Details
{
    public static string When(DateTimeOffset time)
    {
        var local = time.ToLocalTime();
        var clock = local.ToString("h:mm tt", CultureInfo.CurrentCulture);
        return (DateTime.Now.Date - local.Date).Days switch { 0 => $"Today, {clock}", 1 => $"Yesterday, {clock}", _ => $"{local.ToString("MMM d", CultureInfo.CurrentCulture)}, {clock}" };
    }

    /// <summary>A time that is still to come.</summary>
    public static string Next(DateTime time)
    {
        var clock = time.ToString("h:mm tt", CultureInfo.CurrentCulture);
        return (time.Date - DateTime.Now.Date).Days switch { 0 => $"Today, {clock}", 1 => $"Tomorrow, {clock}", _ => $"{time.ToString("MMM d", CultureInfo.CurrentCulture)}, {clock}" };
    }

    public static string Day(DateTimeOffset time) => time.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.CurrentCulture);

    /// <summary>A date that was read as 2026-12-24. Everything else stays as it is.</summary>
    public static string Day(string date) =>
        DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day) ? day.ToString("MMM d, yyyy", CultureInfo.CurrentCulture) : date;

    public static string WhenExactly(DateTimeOffset time) => time.ToLocalTime().ToString("MMM d, h:mm:ss tt", CultureInfo.CurrentCulture);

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
