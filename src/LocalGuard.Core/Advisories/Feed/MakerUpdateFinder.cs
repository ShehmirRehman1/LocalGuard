using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Finds installed desktop apps whose makers offer a newer version than the package managers do. Works on this PC, with the daily list.</summary>
public static class MakerUpdateFinder
{
    public static (int AppsTotal, int AppsKnown) Find(IReadOnlyList<InstalledApplication> apps, UpdateSummary updates, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(feed);

        var desktop = apps.Where(a => a.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase)).ToList();
        var offered = updates.PendingUpdates.Select(u => KeyOf(u.Name)).ToHashSet(StringComparer.Ordinal);
        var known = desktop.Select(a => (App: a, Release: Match(a, feed.MakerReleases))).Where(p => p.Release is not null).ToList();
        updates.FromMakers =
        [
            .. known.Where(p => !offered.Contains(KeyOf(p.App.Name)) && IsNewer(p.Release!.Version, p.App.Version)).Select(p => new MakerUpdate
            {
                Name = p.App.Name, Publisher = p.App.Publisher ?? string.Empty, InstalledVersion = p.App.Version, NewVersion = p.Release!.Version,
                Url = p.Release.Url, Sha256 = p.Release.Sha256, Page = p.Release.Page, FirstSeen = p.Release.FirstSeen
            })
        ];
        return (desktop.Count, known.Count);
    }

    /// <summary>The same app from the same maker, compared the same way here and after an installation.</summary>
    public static bool IsSameApp(string name, string otherName) => KeyOf(name) == KeyOf(otherName);

    public static bool IsNewer(string candidate, string installed) =>
        LooseVersion.TryCompare(candidate, installed, out var order) && order > 0 &&

        // Windows often shows a shorter number: 2026.2 can be 2026.2.3, so this says nothing about which one is newer
        !candidate.StartsWith($"{installed}.", StringComparison.OrdinalIgnoreCase);

    // Two recipes for one app, such as a stable and a test version, would make it a guess
    private static MakerRelease? Match(InstalledApplication app, List<MakerRelease> releases)
    {
        var name = KeyOf(app.Name);
        var maker = AppNameKey.OfMaker(app.Publisher);
        return maker.Length > 0 && releases.FindAll(r => r.Names.Contains(name, StringComparer.Ordinal) && r.Makers.Contains(maker, StringComparer.Ordinal)) is [var only] ? only : null;
    }

    private static string KeyOf(string name) => AppNameKey.Of(UncoveredApps.CleanName(name));
}
