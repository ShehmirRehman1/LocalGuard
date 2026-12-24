using System.Globalization;

namespace LocalGuard.Core.Planning;

/// <summary>Compares version numbers the way app makers really write them.</summary>
public static class LooseVersion
{
    public static bool TryCompare(string actual, string target, out int comparison)
    {
        comparison = 0;
        if (!TryParseNumericVersion(actual, out var a) || !TryParseNumericVersion(target, out var t))
            return false;
        comparison = CompareParsedVersions(a, t);
        return true;
    }

    private readonly record struct ParsedVersion(List<long> Parts, bool IsPreRelease);

    private static bool TryParseNumericVersion(string? raw, out ParsedVersion parsed)
    {
        parsed = default;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        // "3.4.1-2" is the second package of 3.4.1, and "2026-10-02" is a date. "-rc1" is something else
        raw = VersionStabilityFilter.WithRevisionAsPart(raw);
        var isPreRelease = VersionStabilityFilter.IsPreReleaseVersion(raw);
        var clean = raw.Trim().TrimStart('v', 'V').Split(['-', '+', ' '], 2)[0];
        var parts = new List<long>();
        var segs = clean.Split('.');
        foreach (var seg in segs)
        {
            var digits = new string(seg.TakeWhile(char.IsDigit).ToArray());
            if (digits.Length == 0)
            {
                if (parts.Count == 0) return false;
                break;
            }
            if (!long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            {
                return false;
            }
            parts.Add(n);
        }

        if (parts.Count == 0) return false;
        parsed = new ParsedVersion(parts, isPreRelease);
        return true;
    }

    private static int CompareParsedVersions(ParsedVersion left, ParsedVersion right)
    {
        var max = Math.Max(left.Parts.Count, right.Parts.Count);
        for (var i = 0; i < max; i++)
        {
            var l = i < left.Parts.Count ? left.Parts[i] : 0;
            var r = i < right.Parts.Count ? right.Parts[i] : 0;
            if (l != r) return l.CompareTo(r);
        }

        // SemVer pre-release always sorts below the corresponding stable release (e.g. 24.09-beta < 24.09)
        if (left.IsPreRelease != right.IsPreRelease)
        {
            return left.IsPreRelease ? -1 : 1;
        }
        return 0;
    }
}
