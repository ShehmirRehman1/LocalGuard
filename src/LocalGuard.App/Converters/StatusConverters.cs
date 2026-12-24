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
        ["LgSuccess"] = "#30D158",
        ["LgSuccessTintBg"] = "#1C30D158",
        ["LgSuccessTintBorder"] = "#4430D158",
        ["LgWarning"] = "#FF9F0A",
        ["LgWarningTintBg"] = "#1CFF9F0A",
        ["LgWarningTintBorder"] = "#44FF9F0A",
        ["LgDanger"] = "#FF453A",
        ["LgDangerTintBg"] = "#1CFF453A",
        ["LgDangerTintBorder"] = "#44FF453A",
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

public sealed class HealthStatusToBrushConverter : IValueConverter
{
    public static readonly HealthStatusToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is HealthStatus hs ? hs : HealthStatus.Unknown) switch
        {
            HealthStatus.Healthy => ThemeBrushCache.Get("LgSuccess"),
            HealthStatus.AttentionRequired => ThemeBrushCache.Get("LgWarning"),
            HealthStatus.Critical => ThemeBrushCache.Get("LgDanger"),
            _ => ThemeBrushCache.Get("LgNeutral")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthStatusToTintBackgroundConverter : IValueConverter
{
    public static readonly HealthStatusToTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is HealthStatus hs ? hs : HealthStatus.Unknown) switch
        {
            HealthStatus.Healthy => ThemeBrushCache.Get("LgSuccessTintBg"),
            HealthStatus.AttentionRequired => ThemeBrushCache.Get("LgWarningTintBg"),
            HealthStatus.Critical => ThemeBrushCache.Get("LgDangerTintBg"),
            _ => ThemeBrushCache.Get("LgNeutralTintBg")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthStatusToTintBorderConverter : IValueConverter
{
    public static readonly HealthStatusToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is HealthStatus hs ? hs : HealthStatus.Unknown) switch
        {
            HealthStatus.Healthy => ThemeBrushCache.Get("LgSuccessTintBorder"),
            HealthStatus.AttentionRequired => ThemeBrushCache.Get("LgWarningTintBorder"),
            HealthStatus.Critical => ThemeBrushCache.Get("LgDangerTintBorder"),
            _ => ThemeBrushCache.Get("LgNeutralTintBorder")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthStatusToHeroGlowConverter : IValueConverter
{
    public static readonly HealthStatusToHeroGlowConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var key = (value is HealthStatus hs ? hs : HealthStatus.Unknown) switch
        {
            HealthStatus.Healthy => "LgHeroGlowHealthy",
            HealthStatus.AttentionRequired => "LgHeroGlowWarning",
            HealthStatus.Critical => "LgHeroGlowDanger",
            _ => "LgHeroGlowNeutral"
        };
        return ThemeBrushCache.Get(key);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthStatusToTextConverter : IValueConverter
{
    public static readonly HealthStatusToTextConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        HealthStatus.Healthy => "Healthy",
        HealthStatus.AttentionRequired => "Attention",
        HealthStatus.Critical => "Critical",
        _ => "Not Checked"
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class HealthStatusToConsumerLabelConverter : IValueConverter
{
    public static readonly HealthStatusToConsumerLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        HealthStatus.Healthy => "Healthy",
        HealthStatus.AttentionRequired => "Needs Attention",
        HealthStatus.Critical => "Action Required",
        _ => "Not Checked"
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToBrushConverter : IValueConverter
{
    public static readonly SeverityToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is FindingSeverity fs ? fs : FindingSeverity.Info) switch
        {
            FindingSeverity.Critical => ThemeBrushCache.Get("LgDanger"),
            FindingSeverity.High => ThemeBrushCache.Get("LgHighRisk"),
            FindingSeverity.Medium => ThemeBrushCache.Get("LgWarning"),
            FindingSeverity.Low => ThemeBrushCache.Get("LgAccent"),
            _ => ThemeBrushCache.Get("LgInfo")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToTintBackgroundConverter : IValueConverter
{
    public static readonly SeverityToTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is FindingSeverity fs ? fs : FindingSeverity.Info) switch
        {
            FindingSeverity.Critical => ThemeBrushCache.Get("LgDangerTintBg"),
            FindingSeverity.High => ThemeBrushCache.Get("LgHighRiskTintBg"),
            FindingSeverity.Medium => ThemeBrushCache.Get("LgWarningTintBg"),
            FindingSeverity.Low => ThemeBrushCache.Get("LgAccentTintBg"),
            _ => ThemeBrushCache.Get("LgInfoTintBg")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SeverityToTintBorderConverter : IValueConverter
{
    public static readonly SeverityToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value is FindingSeverity fs ? fs : FindingSeverity.Info) switch
        {
            FindingSeverity.Critical => ThemeBrushCache.Get("LgDangerTintBorder"),
            FindingSeverity.High => ThemeBrushCache.Get("LgHighRiskTintBorder"),
            FindingSeverity.Medium => ThemeBrushCache.Get("LgWarningTintBorder"),
            FindingSeverity.Low => ThemeBrushCache.Get("LgAccentTintBorder"),
            _ => ThemeBrushCache.Get("LgInfoTintBorder")
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class DispositionToBrushConverter : IValueConverter
{
    public static readonly DispositionToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PlanItemDisposition.WillUpdate => ThemeBrushCache.Get("LgSuccess"),
        PlanItemDisposition.DeferredByLock or PlanItemDisposition.KeepsFailing => ThemeBrushCache.Get("LgWarning"),
        PlanItemDisposition.SkippedOverlap or PlanItemDisposition.WaitingForAge or PlanItemDisposition.OptionalDriver => ThemeBrushCache.Get("LgInfo"),
        _ => ThemeBrushCache.Get("LgNeutral")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class DispositionToTintBackgroundConverter : IValueConverter
{
    public static readonly DispositionToTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PlanItemDisposition.WillUpdate => ThemeBrushCache.Get("LgSuccessTintBg"),
        PlanItemDisposition.DeferredByLock or PlanItemDisposition.KeepsFailing => ThemeBrushCache.Get("LgWarningTintBg"),
        PlanItemDisposition.SkippedOverlap or PlanItemDisposition.WaitingForAge or PlanItemDisposition.OptionalDriver => ThemeBrushCache.Get("LgInfoTintBg"),
        _ => ThemeBrushCache.Get("LgNeutralTintBg")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class DispositionToTintBorderConverter : IValueConverter
{
    public static readonly DispositionToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PlanItemDisposition.WillUpdate => ThemeBrushCache.Get("LgSuccessTintBorder"),
        PlanItemDisposition.DeferredByLock or PlanItemDisposition.KeepsFailing => ThemeBrushCache.Get("LgWarningTintBorder"),
        PlanItemDisposition.SkippedOverlap or PlanItemDisposition.WaitingForAge or PlanItemDisposition.OptionalDriver => ThemeBrushCache.Get("LgInfoTintBorder"),
        _ => ThemeBrushCache.Get("LgNeutralTintBorder")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class DispositionToLabelConverter : IValueConverter
{
    public static readonly DispositionToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PlanItemDisposition.WillUpdate => "Ready",
        PlanItemDisposition.DeferredByLock => "App Running",
        PlanItemDisposition.SkippedOverlap => "Managed Elsewhere",
        PlanItemDisposition.ExcludedByUser => "Excluded",
        PlanItemDisposition.SkippedByPolicy => "Paused by Policy",
        PlanItemDisposition.WaitingForAge => "New, Waiting",
        PlanItemDisposition.KeepsFailing => "Does Not Work",
        PlanItemDisposition.UnknownVersion => "Version Unknown",
        PlanItemDisposition.OptionalDriver => "Optional Driver",
        PlanItemDisposition.NeedsFreshInstall => "Fresh Install Needed",
        _ => "Pending"
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class MaintenanceProfileToLabelConverter : IValueConverter
{
    public static readonly MaintenanceProfileToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        MaintenanceProfile.Balanced => "Balanced",
        MaintenanceProfile.Conservative => "Conservative",
        MaintenanceProfile.BleedingEdge => "Bleeding Edge",
        MaintenanceProfile.Developer => "Developer",
        MaintenanceProfile.AiPowerUser => "AI Power User",
        MaintenanceProfile.SecurityFirst => "Security First",
        MaintenanceProfile.Reproducible => "Reproducible",
        null => string.Empty,
        _ => value.ToString() ?? string.Empty
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class MaintenanceProfileToDescriptionConverter : IValueConverter
{
    public static readonly MaintenanceProfileToDescriptionConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        MaintenanceProfile.Balanced => "Routine updates; pauses risky major jumps",
        MaintenanceProfile.Conservative => "Waits for patches to prove stable",
        MaintenanceProfile.BleedingEdge => "Installs newest releases immediately",
        MaintenanceProfile.Developer => "Protects SDKs, runtimes, and IDE tools",
        MaintenanceProfile.AiPowerUser => "Prioritizes AI coding CLIs and agents",
        MaintenanceProfile.SecurityFirst => "Applies security and OS fixes first",
        MaintenanceProfile.Reproducible => "Holds versions pinned unless unlocked",
        _ => string.Empty
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class UpdateSourceToIconKindConverter : IValueConverter
{
    public static readonly UpdateSourceToIconKindConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var s = value?.ToString() ?? string.Empty;
        if (s.Contains("Windows", StringComparison.OrdinalIgnoreCase) || s.Contains("Defender", StringComparison.OrdinalIgnoreCase))
            return LucideIconKind.Shield;
        if (s.Contains("PowerShell", StringComparison.OrdinalIgnoreCase) || s.Contains("WSL", StringComparison.OrdinalIgnoreCase))
            return LucideIconKind.Terminal;
        if (s.Contains("npm", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("pnpm", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("pip", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("uv", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("cargo", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("dotnet", StringComparison.OrdinalIgnoreCase))
            return LucideIconKind.Boxes;
        return LucideIconKind.Download;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class VersionDisplayConverter : IValueConverter
{
    public static readonly VersionDisplayConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var v = value?.ToString()?.Trim() ?? string.Empty;
        if (v.Equals("Installed", StringComparison.OrdinalIgnoreCase)) return "Current";
        if (v.Equals("Available", StringComparison.OrdinalIgnoreCase)) return "Latest";
        return v;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class StringEqualsConverter : IValueConverter
{
    public static readonly StringEqualsConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class StringNotEqualsConverter : IValueConverter
{
    public static readonly StringNotEqualsConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        !string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NullToBoolConverter : IValueConverter
{
    public static readonly NullToBoolConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value is not null;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class IntZeroToBoolConverter : IValueConverter
{
    public static readonly IntZeroToBoolConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is int count && count == 0;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class IntGreaterThanZeroToBoolConverter : IValueConverter
{
    public static readonly IntGreaterThanZeroToBoolConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is int count && count > 0;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToInstalledBrushConverter : IValueConverter
{
    public static readonly BoolToInstalledBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccess") : ThemeBrushCache.Get("LgWarning");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToStatusTintBackgroundConverter : IValueConverter
{
    public static readonly BoolToStatusTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccessTintBg") : ThemeBrushCache.Get("LgNeutralTintBg");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToStatusTintBorderConverter : IValueConverter
{
    public static readonly BoolToStatusTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccessTintBorder") : ThemeBrushCache.Get("LgNeutralTintBorder");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToActiveBrushConverter : IValueConverter
{
    public static readonly BoolToActiveBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccess") : ThemeBrushCache.Get("LgNeutral");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToSignedTextConverter : IValueConverter
{
    public static readonly BoolToSignedTextConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? "Signed" : value is false ? "Unsigned" : "Unknown";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToSignedBrushConverter : IValueConverter
{
    public static readonly BoolToSignedBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccess") : value is false ? ThemeBrushCache.Get("LgWarning") : ThemeBrushCache.Get("LgNeutral");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToSignedTintBgConverter : IValueConverter
{
    public static readonly BoolToSignedTintBgConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccessTintBg") : value is false ? ThemeBrushCache.Get("LgWarningTintBg") : ThemeBrushCache.Get("LgNeutralTintBg");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BoolToSignedTintBorderConverter : IValueConverter
{
    public static readonly BoolToSignedTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgSuccessTintBorder") : value is false ? ThemeBrushCache.Get("LgWarningTintBorder") : ThemeBrushCache.Get("LgNeutralTintBorder");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ExposureToLabelConverter : IValueConverter
{
    public static readonly ExposureToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? "Network" : "Local only";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ExposureToBrushConverter : IValueConverter
{
    public static readonly ExposureToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgWarning") : ThemeBrushCache.Get("LgNeutral");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ExposureToTintBgConverter : IValueConverter
{
    public static readonly ExposureToTintBgConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgWarningTintBg") : ThemeBrushCache.Get("LgNeutralTintBg");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ExposureToTintBorderConverter : IValueConverter
{
    public static readonly ExposureToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is true ? ThemeBrushCache.Get("LgWarningTintBorder") : ThemeBrushCache.Get("LgNeutralTintBorder");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NetworkStatusToLabelConverter : IValueConverter
{
    public static readonly NetworkStatusToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), "Up", StringComparison.OrdinalIgnoreCase) ? "Connected" : "Disconnected";

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NetworkStatusToBrushConverter : IValueConverter
{
    public static readonly NetworkStatusToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), "Up", StringComparison.OrdinalIgnoreCase)
            ? ThemeBrushCache.Get("LgSuccess")
            : ThemeBrushCache.Get("LgNeutral");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NetworkStatusToTintBgConverter : IValueConverter
{
    public static readonly NetworkStatusToTintBgConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), "Up", StringComparison.OrdinalIgnoreCase)
            ? ThemeBrushCache.Get("LgSuccessTintBg")
            : ThemeBrushCache.Get("LgNeutralTintBg");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class NetworkStatusToTintBorderConverter : IValueConverter
{
    public static readonly NetworkStatusToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), "Up", StringComparison.OrdinalIgnoreCase)
            ? ThemeBrushCache.Get("LgSuccessTintBorder")
            : ThemeBrushCache.Get("LgNeutralTintBorder");

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class PipelineStageStatusToBrushConverter : IValueConverter
{
    public static readonly PipelineStageStatusToBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PipelineStageStatus.Succeeded => ThemeBrushCache.Get("LgSuccess"),
        PipelineStageStatus.Running => ThemeBrushCache.Get("LgAccentHover"),
        PipelineStageStatus.Warning => ThemeBrushCache.Get("LgWarning"),
        PipelineStageStatus.Failed => ThemeBrushCache.Get("LgDanger"),
        PipelineStageStatus.Cancelled => ThemeBrushCache.Get("LgHighRisk"),
        _ => ThemeBrushCache.Get("LgNeutral")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class PipelineStageStatusToTintBackgroundConverter : IValueConverter
{
    public static readonly PipelineStageStatusToTintBackgroundConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PipelineStageStatus.Succeeded => ThemeBrushCache.Get("LgSuccessTintBg"),
        PipelineStageStatus.Running => ThemeBrushCache.Get("LgAccentTintBg"),
        PipelineStageStatus.Warning => ThemeBrushCache.Get("LgWarningTintBg"),
        PipelineStageStatus.Failed or PipelineStageStatus.Cancelled => ThemeBrushCache.Get("LgDangerTintBg"),
        _ => ThemeBrushCache.Get("LgNeutralTintBg")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class PipelineStageStatusToTintBorderConverter : IValueConverter
{
    public static readonly PipelineStageStatusToTintBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PipelineStageStatus.Succeeded => ThemeBrushCache.Get("LgSuccessTintBorder"),
        PipelineStageStatus.Running => ThemeBrushCache.Get("LgAccentTintBorder"),
        PipelineStageStatus.Warning => ThemeBrushCache.Get("LgWarningTintBorder"),
        PipelineStageStatus.Failed or PipelineStageStatus.Cancelled => ThemeBrushCache.Get("LgDangerTintBorder"),
        _ => ThemeBrushCache.Get("LgNeutralTintBorder")
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class PipelineStageStatusToTimelineTypeConverter : IValueConverter
{
    public static readonly PipelineStageStatusToTimelineTypeConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        PipelineStageStatus.Succeeded => TimelineItemType.Success,
        PipelineStageStatus.Running => TimelineItemType.Ongoing,
        PipelineStageStatus.Warning => TimelineItemType.Warning,
        PipelineStageStatus.Failed => TimelineItemType.Error,
        PipelineStageStatus.Cancelled => TimelineItemType.Warning,
        _ => TimelineItemType.Default
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ScheduleFrequencyToLabelConverter : IValueConverter
{
    public static readonly ScheduleFrequencyToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value?.ToString()?.ToUpperInvariant()) switch
        {
            "DAILY" => "Daily",
            "WEEKLY" => "Weekly",
            _ => value?.ToString() ?? string.Empty
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class ScheduleDayToLabelConverter : IValueConverter
{
    public static readonly ScheduleDayToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        (value?.ToString()?.ToUpperInvariant()) switch
        {
            "SUN" => "Sunday",
            "MON" => "Monday",
            "TUE" => "Tuesday",
            "WED" => "Wednesday",
            "THU" => "Thursday",
            "FRI" => "Friday",
            "SAT" => "Saturday",
            _ => value?.ToString() ?? string.Empty
        };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class BackgroundCheckHoursToLabelConverter : IValueConverter
{
    public static readonly BackgroundCheckHoursToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is int hours
            ? hours <= 0 ? "Off" : hours == 1 ? "Every hour" : $"Every {hours} hours"
            : value?.ToString() ?? string.Empty;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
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

public sealed class DiskTelemetryCompactConverter : IValueConverter
{
    public static readonly DiskTelemetryCompactConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DiskHealthInfo disk) return string.Empty;

        var parts = new List<string>(5);
        if (disk.IsLogicalVolume)
            parts.Add($"{disk.FreeSpaceGb:F1} GB free of {disk.TotalSizeGb:F1} GB");
        else if (disk.TotalSizeGb > 0)
            parts.Add($"{disk.TotalSizeGb:F1} GB");

        if (disk.WearPercent.HasValue) parts.Add($"{disk.WearPercent.Value}% wear");
        if (disk.TemperatureCelsius.HasValue) parts.Add($"{disk.TemperatureCelsius.Value} °C");
        if (disk.PowerOnHours.HasValue) parts.Add($"{disk.PowerOnHours.Value:N0}h");
        if (disk.ReadErrorsUncorrected is > 0) parts.Add($"{disk.ReadErrorsUncorrected.Value} err");

        return parts.Count > 0 ? string.Join(" · ", parts) : disk.CapacityDisplay;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class DiskUsedPercentConverter : IValueConverter
{
    public static readonly DiskUsedPercentConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not DiskHealthInfo disk || disk.TotalSizeGb <= 0) return 0d;
        var used = Math.Max(0, disk.TotalSizeGb - disk.FreeSpaceGb);
        return Math.Clamp((used / disk.TotalSizeGb) * 100.0, 0, 100);
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

// =========================================================================
// Consumer-Friendly Formatting Converters (Local Time, Human Sizes, Labels)
// =========================================================================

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

public sealed class DurationMsToHumanConverter : IValueConverter
{
    public static readonly DurationMsToHumanConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        long ms = value switch
        {
            long l => l,
            int i => i,
            double d => (long)d,
            _ => 0
        };
        if (ms <= 0) return "—";
        if (ms < 1000) return "<1s";
        var ts = TimeSpan.FromMilliseconds(ms);
        if (ts.TotalMinutes >= 1)
            return $"{(int)ts.TotalMinutes}m {ts.Seconds}s";
        return $"{ts.TotalSeconds:F1}s";
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class MbToHumanSizeConverter : IValueConverter
{
    public static readonly MbToHumanSizeConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is null) return "Size unknown";
        var mb = value switch
        {
            double d => d,
            float f => f,
            int i => i,
            long l => l,
            _ => 0d
        };
        return FormatMb(mb);
    }

    public static string FormatMb(double mb)
    {
        if (mb <= 0.05) return "0 MB";
        if (mb >= 1024) return $"{mb / 1024.0:F1} GB";
        return mb < 10 ? $"{mb:F1} MB" : $"{mb:F0} MB";
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class FileCountCappedConverter : IValueConverter
{
    public static readonly FileCountCappedConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not int count) return string.Empty;
        return count >= 5000 ? "5,000+ files" : $"{count:N0} files";
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class SourceIdToDisplayNameConverter : IValueConverter
{
    public static readonly SourceIdToDisplayNameConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Format(value?.ToString());

    public static string Format(string? source)
    {
        var trimmed = (source ?? string.Empty).Trim();
        return trimmed.ToLowerInvariant() switch
        {
            "windowsregistry" => "Windows Apps",
            "microsoftstore" => "Microsoft Store",
            "windowsupdate" => "Windows Update",
            "windowsdriver" => "Windows Drivers",
            "nativeaicli" => "AI CLI",
            "powershell" or "psgallery" => "PowerShell",
            "dotnet-tool" => ".NET Tools",
            "gh-ext" => "GitHub CLI",
            "go-tool" => "Go Tools",
            "vscode" => "VS Code",
            "winget" => "WinGet",
            "choco" or "chocolatey" => "Chocolatey",
            "wsl" => "WSL",
            _ => trimmed
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class AuditActionToLabelConverter : IValueConverter
{
    public static readonly AuditActionToLabelConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var raw = (value?.ToString() ?? string.Empty).Trim();
        return raw switch
        {
            "CopyAiBrief" => "Copied AI Brief",
            "ExportHtmlReport" => "Exported HTML Report",
            "ExportAiBriefJson" => "Exported AI Brief JSON",
            "ExportFullDiagnosticJson" => "Exported Diagnostic JSON",
            "ExportPdfReport" => "Exported PDF Report",
            "ExportMarkdownSummary" => "Exported Markdown Report",
            "ExportPlainTextReport" => "Exported Text Report",
            "ExportCsvInventory" => "Exported App Inventory CSV",
            "ExportManifest" => "Exported Setup List",
            "ExportSupportBundleZip" => "Exported Support Bundle",
            "DeviceScanOffline" => "Quick Local Check",
            "DeviceScanOnline" => "Online Update Check",
            "CleanUserPath" => "Cleaned User PATH",
            "RestoreUserPath" => "Restored User PATH",
            "SaveManifestBaseline" => "Saved Setup List",
            "ImportManifestJson" => "Opened Setup List",
            "InstallFromSetupList" => "Installed From Setup List",
            "ActivateLicenseOffline" => "Activated License",
            "CollectPrivilegedHardwareProbe" => "Admin Hardware & TPM Check",
            "CreateRestorePoint" => "Created Restore Point",
            "DefenderQuickScan" => "Defender Malware Scan",
            "DefenderUpdateSignatures" => "Updated Defender Definitions",
            "EnableCoreDefenderAsrAudit" => "Enabled Exploit Protection (Audit)",
            "CleanupWindowsTempAndDeliveryOpt" => "Cleaned Windows Temp Files",
            "EmptyRecycleBin" => "Emptied the Recycle Bin",
            "RemovePreviousWindows" => "Removed the Previous Windows",
            "DismStartComponentCleanup" => "Cleaned Old Update Files",
            "DismCheckHealth" => "Quick System Image Check",
            "DismScanHealth" => "Deep System Image Scan",
            "DismRestoreHealth" => "Repaired System Image",
            "SfcVerifyOnly" => "Verified System Files",
            "SfcScanNow" => "Repaired System Files",
            "OptimizeSystemDrive" => "Optimized System Drive",
            "ExportDriversBackup" => "Backed Up Drivers",
            "RefreshSecurityList" => "Updated Security List",
            "RefreshOsv" => "Checked Package Vulnerabilities",
            _ when raw.StartsWith("Upgrade_", StringComparison.Ordinal) => $"Updated ({SourceIdToDisplayNameConverter.Format(raw[8..])})",
            _ when raw.StartsWith("Uninstall_", StringComparison.Ordinal) => $"Uninstalled ({SourceIdToDisplayNameConverter.Format(raw[10..])})",
            _ when raw.StartsWith("Rollback_", StringComparison.Ordinal) => $"Rolled Back ({SourceIdToDisplayNameConverter.Format(raw[9..])})",
            _ => raw
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class AiToolVersionStatusBrushConverter : IValueConverter
{
    public static readonly AiToolVersionStatusBrushConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var v = value?.ToString() ?? string.Empty;
        if (v.Contains("error", StringComparison.OrdinalIgnoreCase) || v.Contains("exit -", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgDanger");
        if (v.Contains("warning", StringComparison.OrdinalIgnoreCase) || v.Contains("could not", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgWarning");
        return ThemeBrushCache.Get("LgTextSecondary");
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class AiToolVersionToBadgeBgConverter : IValueConverter
{
    public static readonly AiToolVersionToBadgeBgConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var v = value?.ToString() ?? string.Empty;
        if (v.Contains("error", StringComparison.OrdinalIgnoreCase) || v.Contains("exit -", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgDangerTintBg");
        if (v.Contains("warning", StringComparison.OrdinalIgnoreCase) || v.Contains("could not", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgWarningTintBg");
        return ThemeBrushCache.Get("LgNeutralTintBg");
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class AiToolVersionToBadgeBorderConverter : IValueConverter
{
    public static readonly AiToolVersionToBadgeBorderConverter Instance = new();

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var v = value?.ToString() ?? string.Empty;
        if (v.Contains("error", StringComparison.OrdinalIgnoreCase) || v.Contains("exit -", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgDangerTintBorder");
        if (v.Contains("warning", StringComparison.OrdinalIgnoreCase) || v.Contains("could not", StringComparison.OrdinalIgnoreCase))
            return ThemeBrushCache.Get("LgWarningTintBorder");
        return ThemeBrushCache.Get("LgNeutralTintBorder");
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
