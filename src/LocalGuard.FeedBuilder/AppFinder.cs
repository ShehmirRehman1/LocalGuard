using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Planning;

namespace LocalGuard.FeedBuilder;

/// <summary>
/// Finds which apps of the WinGet catalog have public hole records. An app is only accepted when its maker and its name
/// both fit, and when its newest version makes sense next to the recorded versions.
/// The result is a file that is read by a person before it is used. It is not made again every day: an app whose newest
/// version has an open hole would fail the version test and vanish from the list just when it matters.
/// </summary>
public static class AppFinder
{
    public const string IdPrefix = "found-";

    /// <summary>Joins catalog apps with record names. NVD writes "maker:app", the official CVE list "Maker/App".</summary>
    public static List<ProductSource> Match(IReadOnlyList<CatalogApp> apps, IEnumerable<string> nvdNames, IEnumerable<string> makerNames, IReadOnlyList<ProductSource> known)
    {
        ArgumentNullException.ThrowIfNull(apps);
        ArgumentNullException.ThrowIfNull(nvdNames);
        ArgumentNullException.ThrowIfNull(makerNames);
        ArgumentNullException.ThrowIfNull(known);

        var knownNames = known.SelectMany(p => p.Cpes).Select(c => c.Split('@')[0]).Concat(known.SelectMany(p => p.MakerNames)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var nvd = nvdNames.Where(n => !knownNames.Contains(n)).ToLookup(n => KeyOf(n, ':'));
        var makers = makerNames.Where(n => !known.Any(p => p.MakerNames.Exists(m => MakerRecordReader.NameMatches(n, m)))).ToLookup(n => KeyOf(n, '/'));

        var groups = new Dictionary<string, ProductSource>(StringComparer.Ordinal);
        foreach (var app in apps.Where(a => !known.Any(p => p.PackageIds.Exists(id => MakerRecordReader.NameMatches(a.Id, id)))))
        {
            var keys = app.Makers.SelectMany(m => app.Names, (m, n) => (m, n)).ToList();
            var cpes = keys.SelectMany(k => nvd[k]).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            var records = keys.SelectMany(k => makers[k]).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            if (cpes.Count + records.Count == 0) continue;

            // Editions of one app, such as its beta, share the same records
            var group = string.Join('|', cpes.Concat(records));
            if (!groups.TryGetValue(group, out var product))
            {
                groups[group] = product = new ProductSource { Id = IdPrefix + app.Id.ToLowerInvariant(), Name = app.Name, Cpes = cpes, MakerNames = records, IsFound = true };
            }

            product.PackageIds.Add(app.Id);
            product.ExactNames = [.. product.ExactNames.Append(app.Name).Distinct(StringComparer.OrdinalIgnoreCase)];
            product.Makers = [.. product.Makers.Union(app.Makers, StringComparer.Ordinal).Order(StringComparer.Ordinal)];
        }

        return [.. groups.Values];
    }

    /// <summary>Drops every app whose newest version does not fit the records. <paramref name="feed"/> must be built from the same products.</summary>
    public static List<ProductSource> KeepSensible(IEnumerable<ProductSource> products, HoleFeed feed, IEnumerable<CatalogApp> apps)
    {
        ArgumentNullException.ThrowIfNull(products);
        ArgumentNullException.ThrowIfNull(feed);
        var byId = apps.ToDictionary(a => a.Id, StringComparer.OrdinalIgnoreCase);
        var entries = feed.Products.ToDictionary(p => p.Id, StringComparer.Ordinal);
        var kept = new List<ProductSource>();
        foreach (var product in products)
        {
            product.PackageIds.RemoveAll(id => !IsSensible(byId[id], entries[product.Id]));
            if (product.PackageIds.Count == 0) continue;

            var names = product.PackageIds.Select(id => byId[id].Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            product.ExactNames.RemoveAll(n => !names.Contains(n));
            kept.Add(product);
        }

        return kept;
    }

    /// <summary>Keeps every earlier entry with its id, so that an app never silently leaves the list and its history stays connected.</summary>
    public static List<ProductSource> Merge(IReadOnlyList<ProductSource> earlier, IReadOnlyList<ProductSource> found)
    {
        ArgumentNullException.ThrowIfNull(earlier);
        ArgumentNullException.ThrowIfNull(found);
        var result = earlier.ToList();
        foreach (var product in found)
        {
            if (result.Find(p => p.PackageIds.Intersect(product.PackageIds, StringComparer.OrdinalIgnoreCase).Any()) is not { } same)
            {
                result.Add(product);
                continue;
            }

            var taken = result.Where(p => p != same).SelectMany(p => p.PackageIds).ToHashSet(StringComparer.OrdinalIgnoreCase);
            same.PackageIds = [.. same.PackageIds.Union(product.PackageIds.Where(id => !taken.Contains(id)), StringComparer.OrdinalIgnoreCase)];
            same.Cpes = Union(same.Cpes, product.Cpes);
            same.MakerNames = Union(same.MakerNames, product.MakerNames);
            same.ExactNames = Union(same.ExactNames, product.ExactNames);
            same.Makers = Union(same.Makers, product.Makers);
        }

        return [.. result.OrderBy(p => p.Id, StringComparer.Ordinal)];
    }

    private static bool IsSensible(CatalogApp app, HoleProduct product)
    {
        // Windows must show the version in the same numbering as the catalog, or every comparison is meaningless
        if (app.VersionInWindows is { } shown && FirstPart(shown) != FirstPart(app.Version)) return false;

        var ends = product.Holes.Select(h => h.Before ?? h.Through ?? h.Exactly!).ToList();
        return ends.Count > 0 &&
               ends.TrueForAll(end => LooseVersion.TryCompare(end, app.Version, out var order) && order <= 0) &&
               HoleMatcher.CountHoles(product, app.Version) == 0;
    }

    private static string FirstPart(string version) => version.TrimStart('v', 'V').Split('.')[0];

    private static (string Maker, string Name) KeyOf(string recordName, char separator)
    {
        var parts = recordName.Split(separator, 2);
        return (AppNameKey.OfMaker(parts[0]), AppNameKey.Of(parts[^1]));
    }

    private static List<string> Union(List<string> first, List<string> second) => [.. first.Union(second, StringComparer.OrdinalIgnoreCase)];
}
