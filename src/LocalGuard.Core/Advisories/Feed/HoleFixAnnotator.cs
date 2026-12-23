using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Works out whether an update on offer really closes the open holes, by checking the offered version too.</summary>
public static class HoleFixAnnotator
{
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

            (match.FixState, var advice) = update is null
                ? (HoleFixState.NoUpdateFound, "LocalGuard found no update for this copy. Check the maker's website, and avoid opening files or links you do not trust with it until then.")
                : HoleMatcher.CountHoles(product, update.AvailableVersion) switch
                {
                    0 => (HoleFixState.UpdateClosesIt, $"The update to {update.AvailableVersion} closes all of them."),
                    null => (HoleFixState.UpdateMayCloseIt, $"An update to {update.AvailableVersion} is available."),
                    1 => (HoleFixState.UpdateIsNotEnough, $"Update to {update.AvailableVersion} anyway. 1 known hole is still open in that version."),
                    var left => (HoleFixState.UpdateIsNotEnough, $"Update to {update.AvailableVersion} anyway. {left} known holes are still open in that version.")
                };
            match.Remediation = advice;
        }
    }
}
