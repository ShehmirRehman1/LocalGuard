using System.Globalization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Advisories.Feed;

/// <param name="AppsKnown">Installed apps for which the list has dates.</param>
public sealed record SupportResult(List<VulnerabilityAdvisoryMatch> Matches, int AppsKnown, int AppsTotal);

/// <summary>
/// Finds apps whose maker stopped fixing security holes. No update can help there.
/// Comparing a version with a version line by as many parts as the line has follows Xeol (Apache 2.0).
/// </summary>
public static class SupportChecker
{
    public const string AdvisoryId = "NO-MORE-FIXES";

    public static SupportResult Check(SoftwareInventory inventory, HoleFeed feed, DateOnly today)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(feed);

        var matches = new List<VulnerabilityAdvisoryMatch>();
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var all = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (app, product) in HoleMatcher.Recognise(inventory, feed))
        {
            all.Add(product?.Id ?? app.Name);
            if (product?.Support is not { } support) continue;

            known.Add(product.Id);
            var version = HoleVersionSchemes.ReadInstalled(app.Version, product.VersionScheme).Lowest;
            if (FindLine(support, version) is not { } line || !line.IsOver(today) || !reported.Add($"{product.Id}|{line.Line}|{version}")) continue;

            matches.Add(new VulnerabilityAdvisoryMatch
            {
                AdvisoryId = AdvisoryId,
                Source = $"{HoleMatcher.SourceName}, end date from {support.Source}",
                ProductName = HoleMatcher.DisplayName(app, product),
                PackageId = app.PackageId,
                InstalledVersion = app.Version,
                Confidence = AdvisoryConfidence.High,
                Severity = line.Line.Length == 0 ? FindingSeverity.High : FindingSeverity.Medium,
                Summary = Describe(line),
                Remediation = support.Advice ?? SuggestLine(product.Name, support, version, today)
            });
        }

        return new SupportResult(matches, known.Count, all.Count);
    }

    /// <summary>
    /// "Update to the newest version" is wrong advice for an app that is over, so its open holes get the right one.
    /// A version line without an update, such as Python 3.13, gets the newer line named.
    /// </summary>
    public static void CorrectAdvice(IEnumerable<VulnerabilityAdvisoryMatch> holes, HoleFeed feed, DateOnly today)
    {
        ArgumentNullException.ThrowIfNull(holes);
        ArgumentNullException.ThrowIfNull(feed);
        foreach (var hole in holes)
        {
            if (feed.Products.Find(p => p.Id == hole.ListProductId) is not { Support: { } support } product) continue;
            if (support.Advice is { } advice && support.Lines.Exists(l => l.Line.Length == 0 && l.IsOver(today))) hole.Remediation = advice;
            else if (hole.FixState == HoleFixState.NoUpdateFound) hole.Remediation = NameNewerLine(product, support, hole.InstalledVersion, today) ?? hole.Remediation;
        }
    }

    private static string? NameNewerLine(HoleProduct product, SupportInfo support, string installed, DateOnly today)
    {
        var version = HoleVersionSchemes.ReadInstalled(installed, product.VersionScheme).Lowest;
        if (FindLine(support, version) is not { Line.Length: > 0 } line || FindNewerLine(support, version, today) is not { } newer) return null;
        var until = newer.EndsOn is { } day ? $"gets fixes until {InWords(day)}" : "still gets fixes";
        return $"LocalGuard found no update within version {line.Line}. {product.Name} {newer.Line} is newer and {until}. Programs made for the old version may need a change before you move.";
    }

    private static SupportLine? FindLine(SupportInfo support, string version)
    {
        var parts = version.Split('.', '-', '+', ' ');
        return support.Lines
            .Where(l => l.Line.Length == 0 || StartsWith(parts, l.Line.Split('.')))
            .MaxBy(l => l.Line.Length == 0 ? 0 : l.Line.Split('.').Length);
    }

    // 3.10.2 belongs to line 3.10 and not to 3.1
    private static bool StartsWith(string[] version, string[] line) =>
        version.Length >= line.Length && line.Zip(version).All(p => p.First.Equals(p.Second, StringComparison.Ordinal));

    private static string Describe(SupportLine line) => (line.Line.Length, line.EndsOn) switch
    {
        (0, { } day) => $"The maker stopped it on {InWords(day)}. New vulnerabilities in it will never be fixed.",
        (0, null) => "The maker stopped it. New vulnerabilities in it will never be fixed.",
        (_, { } day) => $"Version {line.Line} stopped getting security fixes on {InWords(day)}. New vulnerabilities in it stay open.",
        _ => $"Version {line.Line} no longer gets security fixes. New vulnerabilities in it stay open."
    };

    private static SupportLine? FindNewerLine(SupportInfo support, string version, DateOnly today)
    {
        var current = FindLine(support, version)?.Line;
        return support.Lines
            .Where(l => l.Line.Length > 0 && l.Line != current && !l.IsOver(today) && LooseVersion.TryCompare(l.Line, version, out var order) && order > 0)
            .OrderByDescending(l => l.IsLongTerm)
            .ThenByDescending(l => l.Line, Comparer<string>.Create((x, y) => LooseVersion.TryCompare(x, y, out var order) ? order : 0))
            .FirstOrDefault();
    }

    private static string SuggestLine(string name, SupportInfo support, string version, DateOnly today)
    {
        var newer = FindNewerLine(support, version, today);
        if (newer is null) return "Move to a version that its maker still supports, or remove it.";
        return newer.EndsOn is { } day
            ? $"Move to {name} {newer.Line}, which gets fixes until {InWords(day)}. If nothing uses the old version, remove it."
            : $"Move to {name} {newer.Line}, which still gets fixes. If nothing uses the old version, remove it.";
    }

    private static string InWords(DateOnly day) => day.ToString("MMMM d, yyyy", CultureInfo.InvariantCulture);
}
