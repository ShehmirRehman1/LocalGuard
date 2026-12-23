using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Compares installed apps with the security list, entirely on this PC.</summary>
public static class HoleMatcher
{
    public const string SourceName = "LocalGuard security list";
    public const string FoundSourceName = "LocalGuard security list, app recognised by name and maker";

    // Language and editor packages reuse the names of apps ("Python", "Docker"), so only app sources count here.
    private static readonly string[] AppSources = ["WinGet", "Chocolatey", "Scoop", "WindowsRegistry", "MicrosoftStore"];

    // Shared runtimes, helper packages and Windows patches. They are not apps a person would look for in the list.
    private static readonly string[] ComponentPrefixes =
    [
        "Microsoft.VCLibs", "Microsoft.UI.Xaml", "Microsoft.WindowsAppRuntime", "MicrosoftCorporationII.WinAppRuntime",
        "Microsoft.DotNet.Native", "Microsoft.Winget.", "Microsoft.AppInstaller", "Microsoft.DesktopAppInstaller",
        "chocolatey-", "KB1", "KB2", "KB3", "KB4", "KB5"
    ];

    public static HoleEvaluation Evaluate(SoftwareInventory inventory, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(feed);

        var matches = new List<VulnerabilityAdvisoryMatch>();
        var coverage = new HoleCoverage { ListGeneratedUtc = feed.GeneratedUtc };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var apps = Recognise(inventory, feed);

        // Windows itself is not an app, so its products are handled by WindowsPatchChecker
        var installed = apps.Where(a => a.Product is not null).Select(a => a.Product!.Id).ToHashSet(StringComparer.Ordinal);
        coverage.AbsentProducts.UnionWith(feed.Products.Where(p => p.OsBuild is null && !installed.Contains(p.Id)).Select(p => p.Id));

        foreach (var (app, product) in apps)
        {
            if (product is null || product.Holes.Count == 0)
            {
                if (product is not null) coverage.UnreadableProducts.Add(product.Id);
                if (seen.Add($"?|{app.Name}"))
                {
                    coverage.AppsTotal++;
                    coverage.AppsWithoutData.Add(DisplayName(app, product));
                }

                continue;
            }

            var (lowest, highest) = HoleVersionSchemes.ReadInstalled(app.Version, product.VersionScheme);
            if (!seen.Add($"{product.Id}|{VersionKey(highest)}")) continue;

            coverage.AppsTotal++;
            var (open, unclear) = FindOpen(product, lowest, highest);
            if (Compare(lowest, "0") is null || (open.Count == 0 && unclear))
            {
                coverage.AppsWithUnreadableVersion.Add(DisplayName(app, product));
                coverage.UnreadableProducts.Add(product.Id);
                continue;
            }

            coverage.AppsChecked++;
            coverage.AddChecked(product.Id, app.Version);
            if (open.Count > 0) matches.Add(Describe(app, product, open));
        }

        return new HoleEvaluation(matches, coverage);
    }

    /// <summary>The apps on this PC, each with its entry in the list or null.</summary>
    internal static List<(InstalledApplication App, HoleProduct? Product)> Recognise(SoftwareInventory inventory, HoleFeed feed)
    {
        // Entries with a package id come first so a duplicate registry entry never hides the updatable one.
        var apps = inventory.Applications.Where(IsApp)
            .OrderBy(a => string.IsNullOrWhiteSpace(a.PackageId))
            .Select(a => (App: a, Product: FindProduct(a, feed)))
            .ToList();

        // Chocolatey keeps its own record, which goes stale when the app updates itself or is removed another way.
        var knownToWindows = apps.Where(a => a.Product is not null && !IsChocolatey(a.App)).Select(a => a.Product!.Id).ToHashSet(StringComparer.Ordinal);
        apps.RemoveAll(a => a.Product is not null && IsChocolatey(a.App) && knownToWindows.Contains(a.Product.Id));
        return apps;
    }

    /// <summary>Known holes in one version of an app, or null when that version cannot be read.</summary>
    public static int? CountHoles(HoleProduct product, string version)
    {
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(version);
        var (lowest, highest) = HoleVersionSchemes.ReadInstalled(version, product.VersionScheme);
        if (Compare(lowest, "0") is null) return null;

        var (open, unclear) = FindOpen(product, lowest, highest);
        return unclear ? null : open.SelectMany(h => h.Ids).Distinct(StringComparer.OrdinalIgnoreCase).Count();
    }

    /// <summary>The open holes in one installed product, or null when none are known.</summary>
    internal static VulnerabilityAdvisoryMatch? FindHoles(InstalledApplication app, HoleProduct product)
    {
        var (open, _) = FindOpen(product, app.Version, app.Version);
        return open.Count == 0 ? null : Describe(app, product, open);
    }

    public static HoleProduct? FindProduct(InstalledApplication app, HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(feed);

        return feed.Products.FirstOrDefault(p => p.PackageIds.Exists(id => IdMatches(app.PackageId, id)))
            ?? feed.Products.FirstOrDefault(p => NameWordsFit(app.Name, p) &&
                ((!string.IsNullOrWhiteSpace(app.CanonicalId) && p.CanonicalIds.Contains(app.CanonicalId, StringComparer.OrdinalIgnoreCase)) ||
                 p.NamePrefixes.Exists(prefix => StartsWithWord(app.Name, prefix))))
            ?? FindByNameAndMaker(app, feed);
    }

    private static HoleProduct? FindByNameAndMaker(InstalledApplication app, HoleFeed feed)
    {
        var maker = AppNameKey.OfMaker(app.Publisher);
        if (maker.Length == 0) return null;
        var name = UncoveredApps.CleanName(app.Name);
        return feed.Products.Find(p => p.Makers.Contains(maker, StringComparer.Ordinal) && p.ExactNames.Contains(name, StringComparer.OrdinalIgnoreCase));
    }

    private static bool IsApp(InstalledApplication app) =>
        !string.IsNullOrWhiteSpace(app.Name) &&
        !Array.Exists(ComponentPrefixes, p => (app.PackageId ?? app.Name).StartsWith(p, StringComparison.OrdinalIgnoreCase)) &&
        Array.Exists(AppSources, s => app.Source.StartsWith(s, StringComparison.OrdinalIgnoreCase));

    private static bool IsChocolatey(InstalledApplication app) => app.Source.StartsWith("Chocolatey", StringComparison.OrdinalIgnoreCase);

    // Some sources only know the package id, such as "7zip.7zip".
    internal static string DisplayName(InstalledApplication app, HoleProduct? product) =>
        product is not null && app.Name.Equals(app.PackageId, StringComparison.OrdinalIgnoreCase) ? product.Name : app.Name;

    private static bool IdMatches(string? packageId, string pattern)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return false;
        return pattern.EndsWith('*')
            ? packageId.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)
            : packageId.Equals(pattern, StringComparison.OrdinalIgnoreCase);
    }

    private static bool NameWordsFit(string name, HoleProduct product) =>
        product.RequiredNameWords.TrueForAll(w => IsWholeWordOrPhraseMatch(name, w)) &&
        !product.ExcludedNameWords.Exists(w => IsWholeWordOrPhraseMatch(name, w));

    private static bool IsWholeWordOrPhraseMatch(string text, string phrase)
    {
        if (string.IsNullOrWhiteSpace(text) || string.IsNullOrWhiteSpace(phrase)) return false;

        var startIdx = 0;
        while (startIdx <= text.Length - phrase.Length)
        {
            var found = text.IndexOf(phrase, startIdx, StringComparison.OrdinalIgnoreCase);
            if (found < 0) return false;

            var leftOk = found == 0 || !char.IsLetterOrDigit(text[found - 1]);
            var rightIdx = found + phrase.Length;
            var rightOk = rightIdx == text.Length || !char.IsLetterOrDigit(text[rightIdx]);

            if (leftOk && rightOk) return true;
            startIdx = found + 1;
        }

        return false;
    }

    private static bool StartsWithWord(string name, string prefix) =>
        name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
        (name.Length == prefix.Length || !char.IsLetterOrDigit(name[prefix.Length]));

    private static (List<HoleRange> Open, bool Unclear) FindOpen(HoleProduct product, string lowest, string highest)
    {
        var open = FindOpen(product, lowest);
        if (lowest == highest)
        {
            // Windows often shows a shorter number: 2026.2 can be 2026.2.3.7, the version with the fix.
            // For apps checked by hand it is known that this does not happen.
            var certain = product.IsFound ? open.Where(h => h.Before?.StartsWith($"{highest}.", StringComparison.Ordinal) != true).ToList() : open;
            return (certain, certain.Count < open.Count);
        }

        var ids = open.SelectMany(h => h.Ids).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var idsInHighest = FindOpen(product, highest).SelectMany(h => h.Ids).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return (KeepIds(open, idsInHighest.Contains), !ids.SetEquals(idsInHighest));
    }

    private static List<HoleRange> FindOpen(HoleProduct product, string version)
    {
        // Makers often add a catch-all range next to the exact one: "7.6 fixed in 7.6.11" and "1.0 fixed in 7.7.1".
        // Having the fix for the installed release line settles it.
        var line = ReleaseLine(version);
        var fixedInLine = product.Holes
            .Where(h => h.Before is not null)
            .Select(h => (h.Ids, Before: HoleVersionSchemes.Normalize(h.Before!, product.VersionScheme)))
            .Where(h => ReleaseLine(h.Before) == line && Compare(version, h.Before) >= 0)
            .SelectMany(h => h.Ids)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return KeepIds(product.Holes.Where(h => IsAffected(version, h, product.VersionScheme)), id => !fixedInLine.Contains(id));
    }

    private static List<HoleRange> KeepIds(IEnumerable<HoleRange> holes, Func<string, bool> keep) =>
    [
        .. holes.Select(h => h.Ids.TrueForAll(id => keep(id)) ? h : new HoleRange
        {
            From = h.From, FromIsSafe = h.FromIsSafe, Before = h.Before, Through = h.Through, Exactly = h.Exactly,
            Ids = [.. h.Ids.Where(keep)], Exploited = [.. h.Exploited.Where(keep)],
            Severity = h.Severity, Likelihood = h.Likelihood
        }).Where(h => h.Ids.Count > 0)
    ];

    private static string ReleaseLine(string version) => string.Join('.', version.Split('.').Take(2));

    private static bool IsAffected(string version, HoleRange hole, string? scheme)
    {
        if (hole.Exactly is not null) return Compare(version, Bound(hole.Exactly)) == 0;
        if ((hole.Before ?? hole.Through) is not { } end || IsYearVersion(version) != IsYearVersion(end)) return false;
        if (hole.From is not null && (Compare(version, Bound(hole.From)) is not { } start || start < 0 || (start == 0 && hole.FromIsSafe))) return false;
        return hole.Before is not null
            ? Compare(version, Bound(hole.Before)) < 0
            : Compare(version, Bound(hole.Through!)) <= 0;

        string Bound(string published) => HoleVersionSchemes.Normalize(published, scheme);
    }

    // Some makers moved between 14.0 and 2024.4 numbering. The two lines cannot be compared with each other.
    private static bool IsYearVersion(string version) => version.Length >= 4 && Compare(version, "1990") >= 0 && Compare(version, "2100") < 0;

    private static int? Compare(string left, string right) =>
        LooseVersion.TryCompare(left, right, out var order) ? order : null;

    private static string VersionKey(string version)
    {
        var parts = version.Split('.').Select(p => p.TrimStart('0')).ToList();
        while (parts.Count > 1 && parts[^1].Length == 0) parts.RemoveAt(parts.Count - 1);
        return string.Join('.', parts);
    }

    /// <summary>The lowest published version above the installed one in which none of these holes is open, or null when there is none.</summary>
    private static string? FindFixedVersion(HoleProduct product, List<string> openIds, string installed)
    {
        var wanted = openIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var related = new HoleProduct { VersionScheme = product.VersionScheme, Holes = KeepIds(product.Holes, wanted.Contains) };
        return related.Holes
            .Select(h => h.Before)
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .Select(v => (Published: v, Comparable: HoleVersionSchemes.Normalize(v, product.VersionScheme)))
            .Order(Comparer<(string Published, string Comparable)>.Create((x, y) => Compare(x.Comparable, y.Comparable) ?? 0))
            .Where(v => Compare(v.Comparable, installed) > 0 && FindOpen(related, v.Comparable).Count == 0)
            .Select(v => v.Published)
            .FirstOrDefault();
    }

    private static double? FindLikelihood(List<HoleRange> open)
    {
        var scores = open.SelectMany(h => h.Ids, (h, id) => h.Likelihood.GetValueOrDefault(id)).ToList();
        var highest = scores.Max();
        return highest <= 0 && scores.Contains(HoleRange.NotScored) ? null : highest;
    }

    private static VulnerabilityAdvisoryMatch Describe(InstalledApplication app, HoleProduct product, List<HoleRange> open)
    {
        var exploited = open.SelectMany(h => h.Exploited).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var ids = open
            .SelectMany(h => h.Ids, (h, id) => (Id: id, h.Severity, Likelihood: h.Likelihood.GetValueOrDefault(id)))
            .OrderByDescending(h => exploited.Contains(h.Id, StringComparer.OrdinalIgnoreCase))
            .ThenByDescending(h => h.Severity)
            .ThenByDescending(h => h.Likelihood)
            .Select(h => h.Id)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var fixedIn = FindFixedVersion(product, ids, HoleVersionSchemes.ReadInstalled(app.Version, product.VersionScheme).Highest);

        var count = ids.Count == 1 ? "1 known security hole" : $"{ids.Count} known security holes";
        var attackers = exploited.Count switch
        {
            0 => string.Empty,
            1 => " Attackers are already using 1 of them.",
            _ => $" Attackers are already using {exploited.Count} of them."
        };
        if (exploited.Count == 1 && ids.Count == 1) attackers = " Attackers are already using it.";

        return new VulnerabilityAdvisoryMatch
        {
            AdvisoryId = ids[0],
            Source = product.IsFound ? FoundSourceName : SourceName,
            ProductName = DisplayName(app, product),
            PackageId = app.PackageId,
            ListProductId = product.Id,
            InstalledVersion = app.Version,
            Confidence = AdvisoryConfidence.High,
            Severity = exploited.Count > 0 ? FindingSeverity.Critical : open.Max(h => h.Severity),
            CveIds = ids,
            ExploitedCveIds = exploited,
            AttackLikelihood = FindLikelihood(open),
            FixedInVersion = fixedIn,
            Summary = $"This version has {count}.{attackers}",
            Remediation = fixedIn is null
                ? "Update to the newest version. No single fixed version has been published for all of these."
                : $"Update to version {fixedIn} or newer."
        };
    }
}
