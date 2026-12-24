using System.Text.RegularExpressions;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary><paramref name="ProductId"/> and <paramref name="Version"/> are null when the list has no records for this Windows version.</summary>
public sealed record WindowsPatchResult(WindowsPatchState State, VulnerabilityAdvisoryMatch? Match, string? ProductId = null, string? Version = null);

/// <summary>Compares the Windows build number with the security list. Every monthly patch raises that number.</summary>
public static partial class WindowsPatchChecker
{
    [GeneratedRegex(@"\((?<build>\d{5}\.\d{1,6})\)", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex BuildInTitle();

    public static WindowsPatchResult Check(OsInfo os, UpdateSummary updates, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(os);
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(feed);

        var product = feed.Products.Find(p => p.OsBuild is { } build && os.Build.StartsWith($"{build}.", StringComparison.Ordinal));
        if (product is null || product.Holes.Count == 0) return new WindowsPatchResult(WindowsPatchState.NotInList, null);

        var version = $"10.0.{os.Build}";
        var match = HoleMatcher.FindHoles(new InstalledApplication { Name = product.Name, Version = version }, product);
        if (match is null) return new WindowsPatchResult(WindowsPatchState.UpToDate, null, product.Id, version);

        match.IsWindowsItself = true;
        match.Summary = $"Windows is missing patches. {match.Summary}";
        (match.FixState, match.Remediation) = Advise(os, updates, product);
        return new WindowsPatchResult(WindowsPatchState.PatchesMissing, match, product.Id, version);
    }

    /// <summary>Adds the answer about Windows. Holes of a Windows release that is no longer on this PC are gone with it.</summary>
    public static void AddWindows(this HoleCoverage coverage, WindowsPatchResult result, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(feed);
        coverage.Windows = result.State;
        if (result is not { ProductId: { } product, Version: { } version }) return;

        coverage.AddChecked(product, version);
        coverage.AbsentProducts.UnionWith(feed.Products.Where(p => p.OsBuild is not null && p.Id != product).Select(p => p.Id));
    }

    private static (HoleFixState, string) Advise(OsInfo os, UpdateSummary updates, HoleProduct product)
    {
        if (os.PendingReboot == true) return (HoleFixState.UpdateMayCloseIt, "Restart this PC first. An installed Windows update may be waiting for it. Then scan again.");
        if (os.LifecycleStatus == OsLifecycleStatus.EndOfLife) return (HoleFixState.NoUpdateFound, "This Windows release no longer gets free patches. Move to a supported release.");
        if (!updates.OnlineChecksPerformed) return (HoleFixState.NotChecked, "Run an online scan, then install the Windows updates it finds.");

        var pending = updates.PendingUpdates.Where(u => u.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase)).ToList();
        if (pending.Count == 0) return (HoleFixState.NoUpdateFound, "Windows offers no update right now. Open Windows Settings → Windows Update, make sure updates are not paused, and check again.");

        // Windows puts the build an update leads to in its title: "2026-12 Security Update (KB5099999) (26300.300)"
        var left = pending
            .Select(u => BuildInTitle().Match(u.Name))
            .Where(m => m.Success && m.Groups["build"].Value.StartsWith($"{product.OsBuild}.", StringComparison.Ordinal))
            .Select(m => HoleMatcher.CountHoles(product, $"10.0.{m.Groups["build"].Value}"))
            .Min();
        return left switch
        {
            0 => (HoleFixState.UpdateClosesIt, "The Windows update waiting on the Updates page closes all of them."),
            null => (HoleFixState.UpdateMayCloseIt, "Install the Windows updates waiting on the Updates page, then scan again."),
            _ => (HoleFixState.UpdateIsNotEnough, $"Install the Windows update waiting on the Updates page. {left} of them stay open until a later one.")
        };
    }
}
