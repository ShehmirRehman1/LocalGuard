using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LocalGuard.FeedBuilder;

/// <summary>Versions affected by a hole. Exactly one of Before, Through and Exactly is set.</summary>
public readonly record struct AffectedRange(string? From, bool FromIsSafe, string? Before, string? Through, string? Exactly);

/// <summary>
/// Reads the "affected" part of official CVE records. Makers write versions in many ways, so anything that is
/// not clearly a version is skipped rather than guessed.
/// </summary>
public static partial class MakerRecordReader
{
    private static readonly string[] OtherPlatforms = ["android", "ios", "ipados", "macos", "mac os", "linux", "chromeos", "bsd"];

    public sealed record Entry(string Name, JsonElement Versions);

    private readonly record struct VersionEntry(string Version, bool IsAffected, string? LessThan, string? LessThanOrEqual);

    [GeneratedRegex(@"^v?(?:\d{1,4}|\d{1,6}(?:\.\d{1,9}){1,5}(?:[-.+]?[A-Za-z0-9][A-Za-z0-9.-]{0,15})?)\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex VersionText();

    [GeneratedRegex(@"^(?:versions? )?(?<v>\S+) (?:and|or) (?:earlier|prior|below|older)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex AndEarlier();

    [GeneratedRegex(@"^(?<major>\d{1,4})\.\*\z", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex WholeBranch();

    public static bool NameMatches(string name, string pattern)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(pattern);
        return pattern.EndsWith('*')
            ? name.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)
            : name.Equals(pattern, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Products named in the record that can run on Windows.</summary>
    public static IEnumerable<Entry> ReadAffected(JsonElement record)
    {
        if (!record.TryGetProperty("containers", out var containers) ||
            !containers.TryGetProperty("cna", out var maker) ||
            !maker.TryGetProperty("affected", out var affected) ||
            affected.ValueKind != JsonValueKind.Array)
        {
            yield break;
        }

        foreach (var item in affected.EnumerateArray())
        {
            var product = Text(item, "product") ?? string.Empty;
            if (IsOtherPlatform([product]) || (item.TryGetProperty("platforms", out var platforms) && IsOtherPlatform(Strings(platforms)))) continue;
            if (item.TryGetProperty("versions", out var versions) && versions.ValueKind == JsonValueKind.Array)
            {
                yield return new Entry($"{Text(item, "vendor")}/{product}", versions);
            }
        }
    }

    public static IEnumerable<AffectedRange> ReadRanges(JsonElement versions, bool longTermSupport)
    {
        var entries = versions.EnumerateArray()
            .Select(v => new VersionEntry(Text(v, "version") ?? string.Empty, Text(v, "status") == "affected", Bound(v, "lessThan"), Bound(v, "lessThanOrEqual")))
            .ToList();

        return entries.Exists(e => e.IsAffected)
            ? entries.Where(e => e.IsAffected).Select(ReadEntry).OfType<AffectedRange>()
            : ReadSafeVersions(entries, longTermSupport);
    }

    private static AffectedRange? ReadEntry(VersionEntry entry)
    {
        var version = entry.Version.Trim();
        if (entry.LessThan is not null || entry.LessThanOrEqual is not null) return Range(version, entry.LessThan, entry.LessThanOrEqual);

        if (version.Contains('<', StringComparison.Ordinal) || version.Contains('>', StringComparison.Ordinal))
        {
            string? from = null, before = null, through = null;
            foreach (var part in version.Split(',', StringSplitOptions.TrimEntries))
            {
                if (part.StartsWith(">=", StringComparison.Ordinal)) from = part[2..].Trim();
                else if (part.StartsWith("<=", StringComparison.Ordinal)) through = part[2..].Trim();
                else if (part.StartsWith('<')) before = part[1..].Trim();
                else return null;
            }

            return Range(from, before, through);
        }

        if (AndEarlier().Match(version) is { Success: true } earlier) return Range(null, null, earlier.Groups["v"].Value);

        version = version.TrimStart('=').Trim();
        return IsVersion(version) && version != "0" ? new AffectedRange(null, false, null, null, version) : null;
    }

    // Mozilla lists the versions that are safe: "153.8 up to 153.*" for the long-term release, "161 up to *" for everyone else.
    private static IEnumerable<AffectedRange> ReadSafeVersions(List<VersionEntry> entries, bool longTermSupport)
    {
        string? from = null;
        foreach (var entry in entries.Where(e => IsVersion(e.Version)))
        {
            if (entry.LessThanOrEqual == "*")
            {
                if (!longTermSupport) yield return new AffectedRange(null, false, entry.Version, null, null);
            }
            else if (longTermSupport && entry.LessThanOrEqual is { } end && WholeBranch().Match(end) is { Success: true } branch)
            {
                yield return new AffectedRange(from, false, entry.Version, null, null);
                from = (int.Parse(branch.Groups["major"].Value, CultureInfo.InvariantCulture) + 1).ToString(CultureInfo.InvariantCulture);
            }
        }
    }

    private static AffectedRange? Range(string? from, string? before, string? through)
    {
        var start = from is not null && IsVersion(from) && from.Any(c => c is >= '1' and <= '9') && from != before ? from : null;
        if (before is not null) return IsVersion(before) ? new AffectedRange(start, false, before, null, null) : null;
        return through is not null && IsVersion(through) ? new AffectedRange(start, false, null, through, null) : null;
    }

    private static bool IsVersion(string text) => VersionText().IsMatch(text);

    private static bool IsOtherPlatform(IReadOnlyCollection<string> names) =>
        !names.Any(n => n.Contains("windows", StringComparison.OrdinalIgnoreCase)) &&
        names.Any(n => Array.Exists(OtherPlatforms, p => Regex.IsMatch(n, $@"\b{p}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))));

    private static List<string> Strings(JsonElement array) =>
        array.ValueKind == JsonValueKind.Array
            ? [.. array.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!)]
            : [];

    private static string? Bound(JsonElement version, string name) => Text(version, name)?.TrimStart('<', ' ');

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
