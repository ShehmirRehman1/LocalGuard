using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.FeedBuilder;

/// <summary>Turns public vulnerability records into the small per-app list LocalGuard downloads.</summary>
public sealed partial class HoleFeedFactory
{
    /// <summary>All apps on earth have over 300,000 scored holes, so far fewer means that the file was cut off.</summary>
    private const int FewestScores = 200_000;

    /// <summary>The maker denies the hole, or it is in a website and not in an installed app.</summary>
    private static readonly HashSet<string> NotRealTags = new(["disputed", "exclusively-hosted-service"], StringComparer.OrdinalIgnoreCase);

    /// <summary>The old scale ends at "high" and gives 10 to much that is not critical today.</summary>
    private const double HighestOldScore = 8.9;

    public const string Attribution =
        "Contains data from the NVD, the CVE Program, CISA KEV, FIRST EPSS, LOLDrivers (Apache 2.0) and endoflife.date (MIT). This product uses NVD data but is not endorsed or certified by the NVD.";

    private readonly List<ProductSource> _products;
    private readonly Dictionary<string, List<(ProductSource Product, string[] Editions)>> _byCpe = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string ProductId, AffectedRange Range), RangeData> _ranges = [];
    private readonly HashSet<string> _withdrawn = new(StringComparer.OrdinalIgnoreCase);

    private sealed class RangeData
    {
        public SortedSet<string> Ids { get; } = new(StringComparer.OrdinalIgnoreCase);
        public double WorstScore { get; set; }
    }

    public HoleFeedFactory(IEnumerable<ProductSource> products)
    {
        _products = [.. products];
        foreach (var product in _products)
        {
            foreach (var cpe in product.Cpes)
            {
                var split = cpe.Split('@', 2);
                if (!_byCpe.TryGetValue(split[0], out var list)) _byCpe[split[0]] = list = [];
                list.Add((product, split.Length == 2 ? split[1].Split(',') : []));
            }
        }
    }

    /// <summary>The names, as <c>maker:app</c>, of the Windows apps in an NVD record.</summary>
    public static IEnumerable<string> ReadAppNames(NvdCve cve)
    {
        ArgumentNullException.ThrowIfNull(cve);
        return cve.Configurations.Where(CanRunOnWindows).SelectMany(c => c.Nodes).SelectMany(n => n.CpeMatch).Where(m => m.Vulnerable)
            .Select(m => CpeSeparator().Split(m.Criteria))
            .Where(c => c.Length == 13 && c[2] == "a" && IsWindowsTarget(c[10]))
            .Select(c => $"{c[3]}:{c[4]}");
    }

    [GeneratedRegex(@"(?<!\\):", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex CpeSeparator();

    [GeneratedRegex(@"\b(?:on|for) (?:Android|iOS|iPadOS|macOS|Mac|Linux|ChromeOS)\b,? (?:prior|before|versions?|\d)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex OtherPlatformVersion();

    [GeneratedRegex(@"^(?<release>\d+\.\d+\.\d+)[-.]?(?:a|b|rc|alpha|beta|preview)[-.]?\d*(?:[.-].*)?\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PreviewOfRelease();

    [GeneratedRegex(@"\bonly (?:affects|affected|impacts) [^.]{0,60}\b(?:Android|iOS|iPadOS|macOS|Mac|Linux)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 1000)]
    private static partial Regex OnlyOtherPlatform();

    /// <summary>Adds an NVD record. Returns false when NVD has not said which versions are affected yet.</summary>
    public bool Add(NvdCve cve)
    {
        ArgumentNullException.ThrowIfNull(cve);
        if (cve.VulnStatus.Equals("Rejected", StringComparison.OrdinalIgnoreCase) || cve.CveTags.Exists(t => t.Tags.Exists(NotRealTags.Contains)))
        {
            _withdrawn.Add(cve.Id);
            return true;
        }

        if (cve.Configurations.Count == 0) return false;

        foreach (var match in cve.Configurations.Where(CanRunOnWindows).SelectMany(c => c.Nodes).SelectMany(n => n.CpeMatch).Where(m => m.Vulnerable))
        {
            var cpe = CpeSeparator().Split(match.Criteria);
            if (cpe.Length != 13 || !IsWindowsTarget(cpe[10])) continue;
            if (!_byCpe.TryGetValue($"{cpe[3]}:{cpe[4]}", out var candidates)) continue;

            foreach (var (product, editions) in candidates)
            {
                if (cpe[2] != (product.OsBuild is null ? "a" : "o")) continue;
                if (editions.Length > 0 && !editions.Contains(cpe[9], StringComparer.OrdinalIgnoreCase)) continue;
                if (ToRange(match, cpe) is { } range) AddRange(product, cve, range);
            }
        }

        return true;
    }

    /// <summary>Adds the maker's own record from the official CVE list for a hole that NVD has not processed.</summary>
    public void AddMakerRecord(NvdCve cve, JsonElement record)
    {
        ArgumentNullException.ThrowIfNull(cve);
        foreach (var entry in MakerRecordReader.ReadAffected(record))
        {
            foreach (var product in _products.Where(p => p.MakerNames.Exists(n => MakerRecordReader.NameMatches(entry.Name, n))))
            {
                foreach (var range in MakerRecordReader.ReadRanges(entry.Versions, product.LongTermSupport))
                {
                    AddRange(product, cve, range);
                }
            }
        }
    }

    private void AddRange(ProductSource product, NvdCve cve, AffectedRange raw)
    {
        if (Clean(raw, product) is not { } range) return;
        if (product.IgnoreCves.Contains(cve.Id, StringComparer.OrdinalIgnoreCase)) return;
        var description = cve.Descriptions.Find(d => d.Lang == "en")?.Value ?? string.Empty;
        if (DescribesOtherPlatform(description) || description.TrimStart('*', ' ').StartsWith("DISPUTED", StringComparison.Ordinal)) return;

        if (!_ranges.TryGetValue((product.Id, range), out var data)) _ranges[(product.Id, range)] = data = new RangeData();
        data.Ids.Add(cve.Id);
        data.WorstScore = Math.Max(data.WorstScore, Score(cve.Metrics));
    }

    public HoleFeed Build(IReadOnlySet<string> exploited, IReadOnlyDictionary<string, double> attackLikelihood, DateTimeOffset generatedUtc)
    {
        ArgumentNullException.ThrowIfNull(exploited);
        ArgumentNullException.ThrowIfNull(attackLikelihood);

        var holes = _ranges.ToLookup(r => r.Key.ProductId, r => new HoleRange
        {
            From = r.Key.Range.From,
            FromIsSafe = r.Key.Range.FromIsSafe,
            Before = r.Key.Range.Before,
            Through = r.Key.Range.Through,
            Exactly = r.Key.Range.Exactly,
            Ids = [.. r.Value.Ids],
            Exploited = [.. r.Value.Ids.Where(exploited.Contains)],
            Severity = ToSeverity(r.Value.WorstScore),
            Likelihood = r.Value.Ids
                .Select(id => (Id: id, Score: attackLikelihood.TryGetValue(id, out var score) ? Math.Round(score, 3) : HoleRange.NotScored))
                .Where(s => s.Score is HoleRange.NotScored or >= 0.01)
                .ToDictionary(s => s.Id, s => s.Score, StringComparer.Ordinal)
        }, StringComparer.Ordinal);

        var feed = new HoleFeed { GeneratedUtc = generatedUtc, Attribution = Attribution };
        foreach (var product in _products)
        {
            var entry = product.ToFeedProduct();
            entry.Holes = [.. holes[product.Id].OrderBy(h => h.Ids[0], StringComparer.Ordinal)];
            feed.Products.Add(entry);
        }

        return feed;
    }

    /// <summary>Reasons not to publish. An empty or stale list would tell people they are safe when we do not know.</summary>
    public List<string> FindProblems(HoleFeed feed, DateTimeOffset newestSourceUtc, int exploitedCount, int scoredCount, HoleFeed? previous = null)
    {
        ArgumentNullException.ThrowIfNull(feed);
        var problems = new List<string>();
        if (feed.GeneratedUtc - newestSourceUtc > TimeSpan.FromDays(4)) problems.Add($"NVD data is too old ({newestSourceUtc:u}).");
        if (feed.AbusedDrivers.Sum(d => d.Hashes.Count) is var hashes && hashes < 1500) problems.Add($"The abused driver list has only {hashes} files.");
        if (feed.MakerReleases.Count < 150) problems.Add($"There are only {feed.MakerReleases.Count} releases from makers.");
        if (exploitedCount < 1000) problems.Add($"CISA KEV has only {exploitedCount} entries.");
        if (scoredCount < FewestScores) problems.Add($"FIRST EPSS has only {scoredCount} entries.");
        problems.AddRange(_products
            .Where(p => p.MustHaveHoles && feed.Products.Find(f => f.Id == p.Id)!.Holes.Count == 0)
            .Select(p => $"{p.Name} has no vulnerabilities, so its data is probably broken."));

        // Holes are almost never withdrawn, so a sudden drop means a source is broken or was tampered with.
        if (previous is not null && CountHoles(feed) is var now && CountHoles(previous) is var before && now < before * 0.99)
        {
            problems.Add($"The list lost too many vulnerabilities since the last one ({before} to {now}).");
        }

        foreach (var old in previous?.Products ?? [])
        {
            var had = old.Holes.SelectMany(h => h.Ids).Distinct(StringComparer.OrdinalIgnoreCase).Count(id => !_withdrawn.Contains(id));
            var has = feed.Products.Find(p => p.Id == old.Id) is { } current ? CountHoles(current) : 0;
            if (had >= 10 && has < had * 0.9) problems.Add($"{old.Name} lost too many vulnerabilities since the last list ({had} to {has}).");
        }

        return problems;
    }

    /// <summary>NVD publishes one file per year since 2002. A missing one would silently hide that year's holes.</summary>
    public static List<int> FindMissingYears(IReadOnlyCollection<int> years, int currentYear) =>
        [.. Enumerable.Range(2002, currentYear - 2002 + 1).Except(years)];

    /// <summary>The file of a new year appears some days after New Year.</summary>
    public static int LastYearNeeded(DateTimeOffset newestSourceUtc) => newestSourceUtc.AddDays(-14).Year;

    private static int CountHoles(HoleProduct product) => product.Holes.SelectMany(h => h.Ids).Distinct(StringComparer.OrdinalIgnoreCase).Count();

    public static int CountHoles(HoleFeed feed)
    {
        ArgumentNullException.ThrowIfNull(feed);
        return feed.Products.SelectMany(p => p.Holes).SelectMany(h => h.Ids).Distinct(StringComparer.OrdinalIgnoreCase).Count();
    }

    private static bool CanRunOnWindows(NvdConfiguration configuration)
    {
        if (!string.Equals(configuration.Operator, "AND", StringComparison.OrdinalIgnoreCase)) return true;
        var platforms = configuration.Nodes
            .Where(n => n.CpeMatch.Count > 0 && n.CpeMatch.TrueForAll(m => !m.Vulnerable && m.Criteria.StartsWith("cpe:2.3:o:", StringComparison.Ordinal)))
            .SelectMany(n => n.CpeMatch)
            .ToList();
        return platforms.Count == 0 || platforms.Exists(m => m.Criteria.StartsWith("cpe:2.3:o:microsoft:windows", StringComparison.Ordinal));
    }

    private static bool IsWindowsTarget(string targetSoftware) =>
        targetSoftware is "*" or "-" || targetSoftware.StartsWith("windows", StringComparison.OrdinalIgnoreCase);

    private static bool DescribesOtherPlatform(string description) =>
        !description.Contains("Windows", StringComparison.OrdinalIgnoreCase) &&
        (OtherPlatformVersion().IsMatch(description) || OnlyOtherPlatform().IsMatch(description));

    private static AffectedRange? ToRange(NvdCpeMatch match, string[] cpe)
    {
        var from = match.VersionStartIncluding ?? match.VersionStartExcluding;
        if (match.VersionEndExcluding is not null) return new AffectedRange(from, match.VersionStartExcluding is not null, match.VersionEndExcluding, null, null);
        if (match.VersionEndIncluding is not null) return new AffectedRange(from, match.VersionStartExcluding is not null, null, match.VersionEndIncluding, null);

        // "Every version" records are never narrowed down later, so they would flag up-to-date apps forever.
        return cpe[5] is "*" or "-" || cpe[6] is not ("*" or "-") ? null : new AffectedRange(null, false, null, null, cpe[5]);
    }

    /// <summary>Drops versions that cannot be compared. Returns null when nothing useful is left.</summary>
    private static AffectedRange? Clean(AffectedRange range, ProductSource product)
    {
        var before = Clean(range.Before);
        if (before is not null && PreviewOfRelease().Match(before) is { Success: true } preview) before = preview.Groups["release"].Value;

        var clean = new AffectedRange(Clean(range.From), range.FromIsSafe, before, Clean(range.Through), Clean(range.Exactly));
        var end = clean.Before ?? clean.Through ?? clean.Exactly;
        if (end is null) return null;

        // Records of one Windows release sometimes name the build of another one, which cannot be compared
        if (product.OsBuild is { } build && !end.StartsWith($"10.0.{build}.", StringComparison.Ordinal)) return null;

        return product.MaxPatch is { } max && end.Split('.') is { Length: >= 3 } parts && int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var patch) && patch > max
            ? null
            : clean;
    }

    private static string? Clean(string? version)
    {
        var clean = version?.Replace("\\", string.Empty, StringComparison.Ordinal);
        return LooseVersion.TryCompare(clean ?? string.Empty, "0", out _) ? clean : null;
    }

    private static double Score(NvdMetrics metrics)
    {
        List<NvdMetric> scores = [.. metrics.V40, .. metrics.V31, .. metrics.V30];
        if (scores.Count > 0) return scores.Max(m => m.CvssData.BaseScore);
        return metrics.V2.Count > 0 ? Math.Min(metrics.V2.Max(m => m.CvssData.BaseScore), HighestOldScore) : 5;
    }

    private static FindingSeverity ToSeverity(double score) => score switch
    {
        >= 9 => FindingSeverity.Critical,
        >= 7 => FindingSeverity.High,
        >= 4 => FindingSeverity.Medium,
        _ => FindingSeverity.Low
    };
}
