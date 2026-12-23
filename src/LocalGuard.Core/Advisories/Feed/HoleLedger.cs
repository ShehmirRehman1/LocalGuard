using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>One open hole in one product. <paramref name="Versions"/> are the installed versions that have it.</summary>
public sealed record KnownHole(string ProductId, string CveId, string ProductName, string Versions, bool IsExploited)
{
    public DateTimeOffset FoundUtc { get; init; }
}

public sealed record ClosedHole(KnownHole Hole, string VersionsNow, HoleOutcome Outcome);

public sealed record HoleChanges(List<KnownHole> Open, List<ClosedHole> Closed);

/// <summary>Works out which remembered holes are gone, and why. It never calls a hole closed because something could not be read.</summary>
public static class HoleLedger
{
    private const string Separator = ", ";
    private static readonly string[] AppListChecks =
    [
        "software.windows-list", .. new[] { "WinGet", "Chocolatey", "Scoop", "MicrosoftStore" }.Select(id => ScanCheckCatalog.SoftwarePrefix + id)
    ];

    /// <summary>A vulnerable copy may be in a list that could not be read, so then nothing can be called gone.</summary>
    public static bool AreAppListsComplete(ScanCoverage scan)
    {
        ArgumentNullException.ThrowIfNull(scan);
        return !scan.Gaps.Any(c => AppListChecks.Contains(c.Id, StringComparer.OrdinalIgnoreCase));
    }

    public static HoleChanges Compare(IReadOnlyList<KnownHole> known, IReadOnlyList<VulnerabilityAdvisoryMatch> matches, HoleCoverage coverage, bool areAppListsComplete)
    {
        ArgumentNullException.ThrowIfNull(known);
        ArgumentNullException.ThrowIfNull(matches);
        ArgumentNullException.ThrowIfNull(coverage);

        var open = matches
            .Where(m => m.ListProductId is { } id && coverage.CheckedVersions.ContainsKey(id))
            .SelectMany(m => m.CveIds, (m, cve) => (Match: m, Cve: cve))
            .GroupBy(x => (Product: x.Match.ListProductId!, Cve: x.Cve.ToUpperInvariant()))
            .Select(g => new KnownHole(
                g.Key.Product,
                g.Key.Cve,
                g.First().Match.ProductName,
                string.Join(Separator, g.Select(x => x.Match.InstalledVersion).Distinct(StringComparer.OrdinalIgnoreCase)),
                g.Any(x => x.Match.ExploitedCveIds.Contains(x.Cve, StringComparer.OrdinalIgnoreCase))))
            .ToList();
        if (!areAppListsComplete) return new HoleChanges(open, []);

        var stillOpen = open.Select(h => (h.ProductId, h.CveId)).ToHashSet();
        return new HoleChanges(open, [.. known.Where(h => !stillOpen.Contains((h.ProductId, h.CveId))).Select(h => Close(h, coverage)).OfType<ClosedHole>()]);
    }

    private static ClosedHole? Close(KnownHole hole, HoleCoverage coverage)
    {
        if (coverage.AbsentProducts.Contains(hole.ProductId)) return new ClosedHole(hole, string.Empty, HoleOutcome.AppRemoved);

        // One copy with an unreadable version may still have the hole
        if (coverage.UnreadableProducts.Contains(hole.ProductId) || !coverage.CheckedVersions.TryGetValue(hole.ProductId, out var versions)) return null;

        var isSameVersion = hole.Versions.Split(Separator).All(v => versions.Contains(v, StringComparer.OrdinalIgnoreCase));
        return new ClosedHole(hole, string.Join(Separator, versions), isSameVersion ? HoleOutcome.ListCorrected : HoleOutcome.VersionChanged);
    }
}
