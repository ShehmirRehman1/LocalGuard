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
                "The installed version cannot be read, so LocalGuard cannot tell whether this update is needed. You can still install it yourself.");
        }

        if (item.NeedsFreshInstall)
        {
            return (PlanItemDisposition.NeedsFreshInstall,
                $"Version {item.AvailableVersion} comes with a different kind of installer, which cannot replace the installed one. Uninstall the app, then install it again. Check before that whether it keeps files or settings you need.");
        }

        var tracked = FindTracked(item);
        if (tracked is { DoesNotStart: true })
        {
            return (PlanItemDisposition.KeepsFailing, $"Version {tracked.Version} did not start on this PC. {tracked.LastError} LocalGuard waits for a newer version.");
        }

        if (tracked?.Failures >= MaxFailures)
        {
            return (PlanItemDisposition.KeepsFailing,
                $"Failed {tracked.Failures} times in a row, so LocalGuard stopped retrying it. Last result: {tracked.LastError}");
        }

        if (GetWaitReason(item, tracked, holes) is { } waiting) return (PlanItemDisposition.WaitingForAge, waiting);

        return item.Source.Equals(DriverSource, StringComparison.OrdinalIgnoreCase)
            ? (PlanItemDisposition.OptionalDriver, "Optional. A working driver rarely needs replacing. Tick it if a device misbehaves or its maker recommends the update.")
            : null;
    }

    private string? GetWaitReason(PendingUpdateItem item, TrackedUpdateRecord? tracked, IReadOnlyCollection<VulnerabilityAdvisoryMatch> holes)
    {
        if (WaitDays <= 0 || ClosesHoles(item, holes)) return null;

        var now = Now ?? DateTimeOffset.UtcNow;
        var released = item.ReleasedUtc <= now.AddDays(1) ? item.ReleasedUtc : null;
        if ((released ?? tracked?.FirstSeenUtc) is not { } start) return null;

        var ready = start.AddDays(WaitDays);
        if (ready <= now) return null;
        var origin = released is null
            ? $"First seen {Day(start.ToLocalTime())}; its source gives no release date."
            : $"Released {Day(start.ToUniversalTime())}."; // many sources give only a day, which a time zone shift would change
        return $"{origin} LocalGuard waits {WaitDays} day(s) in case a new version turns out broken or tampered with. Ready on {Day(ready.ToLocalTime())}.";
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
