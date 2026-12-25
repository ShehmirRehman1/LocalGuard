using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Core.Advisories;

/// <summary>
/// Decides whether a background check has something worth interrupting for: a hole on this PC that attackers already use.
/// Everything else waits until the person opens LocalGuard.
/// </summary>
public sealed class AttackAlertSender(LocalGuardDb db, Func<string, string, Task<bool>> show)
{
    /// <summary>Returns true when an alert was shown. One that could not be shown is tried again after the next check.</summary>
    public async Task<bool> AlertAsync(DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        if (scan.SecurityPosture.HoleCoverage is not { } coverage) return false; // without the security list nothing is known

        var told = db.GetToldAttacks();
        var attacked = scan.SecurityPosture.AdvisoryMatches.Where(m => m.ExploitedCveIds.Count > 0).ToList();
        var open = attacked.SelectMany(Keys).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var fresh = attacked.Where(m => Keys(m).Any(k => !told.Contains(k))).ToList();

        var shown = false;
        if (fresh.Count > 0)
        {
            var (title, body) = Describe(fresh);
            shown = await show(title, body).ConfigureAwait(false);
            if (!shown) open.IntersectWith(told);
        }

        // Closed holes are forgotten, so that one that comes back is told again. What could not be read is not closed.
        var isListComplete = HoleLedger.AreAppListsComplete(scan.Coverage);
        open.UnionWith(told.Where(k => !isListComplete || coverage.UnreadableProducts.Contains(k.Split('|')[0])));
        db.SetToldAttacks(open);
        return shown;
    }

    private static IEnumerable<string> Keys(VulnerabilityAdvisoryMatch match) => match.ExploitedCveIds.Select(id => $"{match.ListProductId ?? match.ProductName}|{id}");

    private static (string Title, string Body) Describe(List<VulnerabilityAdvisoryMatch> matches) => matches is [var only]
        ? ($"Attackers are using a vulnerability in {only.ProductName}", $"You have version {only.InstalledVersion}. {only.Remediation}")
        : ($"Attackers are using vulnerabilities in {matches.Count} of your apps", $"{string.Join(", ", matches.Select(m => m.ProductName).Distinct(StringComparer.OrdinalIgnoreCase))}. Open LocalGuard to see which updates fix them.");
}
