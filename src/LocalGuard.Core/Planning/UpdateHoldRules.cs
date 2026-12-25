using LocalGuard.Core.Guide;
using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

/// <summary>Updates LocalGuard holds back on its own, each with a reason the user can read. The user can still install any of them by hand.</summary>
/// <param name="WaitDays">Days to wait before taking a brand-new version; 0 turns waiting off.</param>
/// <param name="Tracked">When each offered version was first seen and how often it failed.</param>
/// <param name="Now">Clock override for tests.</param>
public sealed record UpdateHoldRules(
    int WaitDays = 0,
    IReadOnlyCollection<TrackedUpdateRecord>? Tracked = null,
    DateTimeOffset? Now = null)
{
    public const int DefaultWaitDays = 3;
    public const int MaxFailures = 3;
    public const string DriverSource = "WindowsDriver";
    public static IReadOnlyList<int> WaitDayOptions { get; } = [0, 1, 3, 7, 14, 30];

    // Browser releases nearly always close holes, often days before the public hole databases list them
    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "Google.Chrome", "Microsoft.Edge", "Microsoft.EdgeWebView2Runtime", "Mozilla.Firefox", "Mozilla.Firefox.ESR",
        "Brave.Brave", "Opera.Opera", "Vivaldi.Vivaldi", "GoogleChrome", "microsoft-edge", "Firefox", "brave", "opera", "vivaldi"
    };

    public (PlanItemDisposition Disposition, string Reason)? Check(PendingUpdateItem item, IReadOnlyCollection<VulnerabilityAdvisoryMatch> holes)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(holes);

        // "Unknown" is WinGet's own word for it, in every display language
        if (item.CurrentVersion.Trim().Equals("Unknown", StringComparison.OrdinalIgnoreCase))
        {
            return (PlanItemDisposition.UnknownVersion,
                "The installed version cannot be read. You can still install the update.");
        }

        if (item.NeedsFreshInstall)
        {
            return (PlanItemDisposition.NeedsFreshInstall,
                $"Version {item.AvailableVersion} needs a new installation. Uninstall the app, then install it again.");
        }

        var tracked = FindTracked(item);
        if (tracked is { DoesNotStart: true })
        {
            return (PlanItemDisposition.KeepsFailing, $"Version {tracked.Version} did not start on this PC. {tracked.LastError} LocalGuard waits for a newer version.");
        }

        if (tracked?.Failures >= MaxFailures)
        {
            return (PlanItemDisposition.KeepsFailing,
                $"It failed {tracked.Failures} times. Last result: {tracked.LastError}");
        }

        if (GetWaitReason(item, holes) is { } waiting) return (PlanItemDisposition.WaitingForAge, waiting);

        return item.Source.Equals(DriverSource, StringComparison.OrdinalIgnoreCase)
            ? (PlanItemDisposition.OptionalDriver, "Optional. A working driver rarely needs a new one.")
            : null;
    }

    /// <summary>The day a new version has waited long enough, or null when nobody knows since when it exists.</summary>
    public DateTimeOffset? ReadyOn(PendingUpdateItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return (ReleasedOn(item) ?? FindTracked(item)?.FirstSeenUtc)?.AddDays(WaitDays);
    }

    private DateTimeOffset? ReleasedOn(PendingUpdateItem item) => item.ReleasedUtc <= (Now ?? DateTimeOffset.UtcNow).AddDays(1) ? item.ReleasedUtc : null;

    private string? GetWaitReason(PendingUpdateItem item, IReadOnlyCollection<VulnerabilityAdvisoryMatch> holes)
    {
        if (WaitDays <= 0 || ClosesHoles(item, holes) || ReadyOn(item) is not { } ready || ready <= (Now ?? DateTimeOffset.UtcNow)) return null;
        return $"Waits until {Day(ready.ToLocalTime())}, {Words.Count(WaitDays, "day")} after {(ReleasedOn(item) is null ? "LocalGuard first saw it" : "its release")}.";
    }

    internal static bool IsBrowser(string packageId) => Browsers.Contains(packageId.Trim());

    private static bool ClosesHoles(PendingUpdateItem item, IReadOnlyCollection<VulnerabilityAdvisoryMatch> holes) =>
        item.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase) ||
        item.Source.Equals("macOSSoftwareUpdate", StringComparison.OrdinalIgnoreCase) ||
        IsBrowser(item.Id) ||
        holes.Any(h =>
            h.FixState is HoleFixState.UpdateClosesIt or HoleFixState.UpdateMayCloseIt or HoleFixState.UpdateIsNotEnough &&
            (item.Id.Equals(h.PackageId, StringComparison.OrdinalIgnoreCase) || item.Name.Equals(h.ProductName, StringComparison.OrdinalIgnoreCase)));

    private TrackedUpdateRecord? FindTracked(PendingUpdateItem item) =>
        Tracked?.FirstOrDefault(t =>
            t.PackageId.Equals(item.Id.Trim(), StringComparison.OrdinalIgnoreCase) &&
            t.Source.Equals(UpdatePlanner.NormalizeSourcePrefix(item.Source), StringComparison.OrdinalIgnoreCase) &&
            t.Version.Equals(item.AvailableVersion.Trim(), StringComparison.OrdinalIgnoreCase));

    private static string Day(DateTimeOffset when) => when.ToString("MMM d", CultureInfo.InvariantCulture);
}
