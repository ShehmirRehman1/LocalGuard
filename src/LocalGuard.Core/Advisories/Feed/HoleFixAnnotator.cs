using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Works out whether an update on offer really closes the open holes, by checking the offered version too.</summary>
public static class HoleFixAnnotator
{
    /// <summary>For an app that no source has an update for.</summary>
    public static string FromItsMaker(VulnerabilityAdvisoryMatch match) => $"Get {(match.FixedInVersion is { Length: > 0 } better ? $"version {better} or newer" : "the newest version")} from its maker's web page.";

    public static void Annotate(IEnumerable<VulnerabilityAdvisoryMatch> matches, UpdateSummary updates, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(matches);
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(feed);
        if (!updates.OnlineChecksPerformed) return;

        foreach (var match in matches)
        {
            if (feed.Products.Find(p => p.Id == match.ListProductId) is not { } product) continue;

            var update = updates.PendingUpdates.Find(u =>
                (!string.IsNullOrWhiteSpace(match.PackageId) && u.Id.Equals(match.PackageId, StringComparison.OrdinalIgnoreCase)) ||
                u.Name.Equals(match.ProductName, StringComparison.OrdinalIgnoreCase));

            var maker = update is null ? updates.FromMakers.Find(u => u.Name.Equals(match.ProductName, StringComparison.OrdinalIgnoreCase)) : null;
            var version = update?.AvailableVersion ?? maker?.NewVersion;
            (match.FixState, var advice) = version is null
                ? (HoleFixState.NoUpdateFound, $"{FromItsMaker(match)} Until then, open only files you trust with it.")
                : HoleMatcher.CountHoles(product, version) switch
                {
                    0 => (HoleFixState.UpdateClosesIt, $"The update to {version} fixes all of them."),
                    null => (HoleFixState.UpdateMayCloseIt, $"An update to {version} is available."),
                    1 => (HoleFixState.UpdateIsNotEnough, $"Update to {version} anyway. 1 known vulnerability stays open."),
                    var left => (HoleFixState.UpdateIsNotEnough, $"Update to {version} anyway. {left} known vulnerabilities stay open.")
                };
            if (update is { NeedsFreshInstall: true }) advice += " Uninstall the app first, then install it again.";
            else if (match.FixState == HoleFixState.UpdateIsNotEnough && update?.FreshInstallVersion is { } newer && HoleMatcher.CountHoles(product, newer) == 0) advice += $" A fresh install of {newer} fixes all of them.";
            match.Remediation = maker is null ? advice : $"{advice} It is under {ScreenNames.Updates}.";
        }
    }
}
