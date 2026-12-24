using System.Collections.Concurrent;
using System.Globalization;
using Avalonia;
using Avalonia.Data.Converters;
using Avalonia.Media;
using LocalGuard.Core.Models;
using Lucide.Avalonia;
using Ursa.Controls;

namespace LocalGuard.App.Converters;

/// <summary>
/// Resolves canonical brushes from Tokens.axaml resources while preserving cached
/// instance identity for headless tests and zero visual drift across views.
/// </summary>
internal static class ThemeBrushCache
{
    private static readonly ConcurrentDictionary<string, IBrush> Cache = new(StringComparer.Ordinal);

    // Single centralized fallback palette used only in headless unit tests where Tokens.axaml is not loaded.
    private static readonly Dictionary<string, string> FallbackHex = new(StringComparer.Ordinal)
    {
        ["LgSuccess"] = "#34C759",
        ["LgSuccessTintBg"] = "#1C34C759",
        ["LgSuccessTintBorder"] = "#4434C759",
        ["LgWarning"] = "#F5B546",
        ["LgWarningTintBg"] = "#1CF5B546",
        ["LgWarningTintBorder"] = "#44F5B546",
        ["LgDanger"] = "#FF6961",
        ["LgDangerTintBg"] = "#1CFF6961",
        ["LgDangerTintBorder"] = "#44FF6961",
        ["LgHighRisk"] = "#FF6961",
        ["LgHighRiskTintBg"] = "#1CFF6961",
        ["LgHighRiskTintBorder"] = "#44FF6961",
        ["LgAccent"] = "#0A84FF",
        ["LgAccentHover"] = "#409CFF",
        ["LgAccentTintBg"] = "#220A84FF",
        ["LgAccentTintBorder"] = "#480A84FF",
        ["LgInfo"] = "#64D2FF",
        ["LgInfoTintBg"] = "#1C64D2FF",
        ["LgInfoTintBorder"] = "#4464D2FF",
        ["LgNeutral"] = "#8E8E93",
        ["LgNeutralTintBg"] = "#16FFFFFF",
        ["LgNeutralTintBorder"] = "#28FFFFFF",
        ["LgTextSecondary"] = "#A1A1A6"
    };

    public static IBrush Get(string resourceKey)
    {
        if (Application.Current is { Resources: { } resources } &&
            resources.TryGetResource(resourceKey, Application.Current.ActualThemeVariant, out var value) &&
            value is IBrush resBrush)
        {
            return resBrush;
        }

        return Cache.GetOrAdd(resourceKey, static key =>
            new SolidColorBrush(Color.Parse(FallbackHex.GetValueOrDefault(key, "#8E8E93"))));
    }
}

public sealed class SafetyClassificationToLabelConverter : IValueConverter
{
    public static readonly SafetyClassificationToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is SafetyClassification sc ? sc : SafetyClassification.Unsupported) switch
        {
            SafetyClassification.Routine => "Safe",
            SafetyClassification.PotentiallyDisruptive => "Caution",
            SafetyClassification.Destructive => "Destructive",
            SafetyClassification.Elevated => "Admin",
            SafetyClassification.ReadOnly => "Read-only",
            _ => "Review"
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SafetyClassificationToBrushConverter : IValueConverter
{
    public static readonly SafetyClassificationToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is SafetyClassification sc ? sc : SafetyClassification.Unsupported) switch
        {
            SafetyClassification.Routine => ThemeBrushCache.Get("LgSuccess"),
            SafetyClassification.PotentiallyDisruptive => ThemeBrushCache.Get("LgWarning"),
            SafetyClassification.Destructive => ThemeBrushCache.Get("LgDanger"),
            SafetyClassification.Elevated or SafetyClassification.ReadOnly => ThemeBrushCache.Get("LgInfo"),
            _ => ThemeBrushCache.Get("LgTextSecondary")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SafetyClassificationToTintBackgroundConverter : IValueConverter
{
    public static readonly SafetyClassificationToTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is SafetyClassification sc ? sc : SafetyClassification.Unsupported) switch
        {
            SafetyClassification.Routine => ThemeBrushCache.Get("LgSuccessTintBg"),
            SafetyClassification.PotentiallyDisruptive => ThemeBrushCache.Get("LgWarningTintBg"),
            SafetyClassification.Destructive => ThemeBrushCache.Get("LgDangerTintBg"),
            SafetyClassification.Elevated or SafetyClassification.ReadOnly => ThemeBrushCache.Get("LgInfoTintBg"),
            _ => ThemeBrushCache.Get("LgNeutralTintBg")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SafetyClassificationToTintBorderConverter : IValueConverter
{
    public static readonly SafetyClassificationToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is SafetyClassification sc ? sc : SafetyClassification.Unsupported) switch
        {
            SafetyClassification.Routine => ThemeBrushCache.Get("LgSuccessTintBorder"),
            SafetyClassification.PotentiallyDisruptive => ThemeBrushCache.Get("LgWarningTintBorder"),
            SafetyClassification.Destructive => ThemeBrushCache.Get("LgDangerTintBorder"),
            SafetyClassification.Elevated or SafetyClassification.ReadOnly => ThemeBrushCache.Get("LgInfoTintBorder"),
            _ => ThemeBrushCache.Get("LgNeutralTintBorder")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class UtcToLocalDisplayConverter : IValueConverter
{
    public static readonly UtcToLocalDisplayConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DateTimeOffset dto) return "—";
        var local = dto.ToLocalTime();
        var mode = parameter?.ToString();
        if (string.Equals(mode, "time", StringComparison.OrdinalIgnoreCase))
            return local.ToString("h:mm:ss tt", culture);
        if (local.Date == DateTime.Now.Date)
            return $"Today, {local.ToString("h:mm tt", culture)}";
        if (local.Date == DateTime.Now.Date.AddDays(-1))
            return $"Yesterday, {local.ToString("h:mm tt", culture)}";
        return local.ToString("MMM d, h:mm tt", culture);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
