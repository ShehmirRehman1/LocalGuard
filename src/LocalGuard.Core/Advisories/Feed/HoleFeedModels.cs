using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Advisories.Feed;

/// <summary>
/// The daily list of known security holes. Every PC downloads the same file and compares it with its own
/// apps locally, so nothing about the PC is ever sent.
/// </summary>
public sealed class HoleFeed
{
    public const int CurrentSchema = 2;

    public int Schema { get; set; } = CurrentSchema;
    public DateTimeOffset GeneratedUtc { get; set; }
    public string Attribution { get; set; } = string.Empty;
    public List<HoleProduct> Products { get; set; } = [];
    public List<AbusedDriver> AbusedDrivers { get; set; } = [];

    /// <summary>The newest version of apps whose makers offer a normal installer.</summary>
    public List<MakerRelease> MakerReleases { get; set; } = [];
}

/// <summary>An installer on its maker's own server, with the exact content it must have.</summary>
public sealed class MakerRelease
{
    /// <summary>Name of the Scoop recipe that keeps watch over it.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Plain forms from <c>AppNameKey</c>. Both a name and a maker must fit the installed app.</summary>
    public List<string> Names { get; set; } = [];
    public List<string> Makers { get; set; } = [];
    public string Version { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>The maker's page.</summary>
    public string Page { get; set; } = string.Empty;

    /// <summary>The day this version was first in the list. The maker may have published it earlier.</summary>
    public DateOnly FirstSeen { get; set; }
}

/// <summary>A driver that attackers use to take control of Windows, recognised by the exact content of its file.</summary>
public sealed class AbusedDriver
{
    /// <summary>Half of a SHA-256 hash is still impossible to match by accident, and keeps the list small.</summary>
    public const int ShortHashLength = 32;

    public string Name { get; set; } = string.Empty;

    /// <summary>True for drivers written by attackers; false for normal drivers with a dangerous weakness.</summary>
    public bool IsMalware { get; set; }
    public List<string> Hashes { get; set; } = [];

    public static string ShortHash(string sha256)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        return sha256[..ShortHashLength].ToUpperInvariant();
    }
}

/// <summary>One app we can recognise on a PC, plus the holes known for it.</summary>
public sealed class HoleProduct
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public List<string> CanonicalIds { get; set; } = [];

    /// <summary>Exact package ids; a trailing <c>*</c> matches any ending.</summary>
    public List<string> PackageIds { get; set; } = [];
    public List<string> NamePrefixes { get; set; } = [];

    /// <summary>Full names that count only when the maker, one of <see cref="Makers"/>, fits too.</summary>
    public List<string> ExactNames { get; set; } = [];
    public List<string> Makers { get; set; } = [];

    /// <summary>True when a program connected this app with its holes by maker and name, not a person.</summary>
    public bool IsFound { get; set; }
    public List<string> RequiredNameWords { get; set; } = [];
    public List<string> ExcludedNameWords { get; set; } = [];
    public string? VersionScheme { get; set; }

    /// <summary>Set for Windows itself: the build number, such as 26300, that these holes belong to.</summary>
    public int? OsBuild { get; set; }
    public List<HoleRange> Holes { get; set; } = [];

    /// <summary>Until when the maker fixes holes, or null when that is not known.</summary>
    public SupportInfo? Support { get; set; }
}

/// <summary>Holes that share the same affected versions.</summary>
public sealed class HoleRange
{
    /// <summary>First affected version, or null when every earlier version is affected.</summary>
    public string? From { get; set; }
    public bool FromIsSafe { get; set; }

    /// <summary>The version that fixes it.</summary>
    public string? Before { get; set; }

    /// <summary>Last affected version, used when the fixed version was never published.</summary>
    public string? Through { get; set; }

    /// <summary>The single affected version.</summary>
    public string? Exactly { get; set; }
    public List<string> Ids { get; set; } = [];
    public List<string> Exploited { get; set; } = [];
    public FindingSeverity Severity { get; set; }

    /// <summary>
    /// EPSS probability (0 to 1) that a hole is attacked in the next 30 days. Holes under 1% are left out,
    /// and <see cref="NotScored"/> marks those EPSS has not rated yet.
    /// </summary>
    public Dictionary<string, double> Likelihood { get; set; } = new(StringComparer.Ordinal);

    public const double NotScored = -1;
}

public static class HoleVersionSchemes
{
    /// <summary>Python's Windows installer writes 3.14.2 as 3.14.2150.0.</summary>
    public const string PythonInstaller = "python-installer";

    /// <summary>ImageMagick publishes 7.1.1-47 and installs as 7.1.1.47.</summary>
    public const string DashBuild = "dash-build";

    /// <summary>Some Zoom installers record 7.3.55624, which drops the third part of 7.3.6.55624.</summary>
    public const string ZoomInstaller = "zoom-installer";

    /// <summary>OpenSSL 1.x counts fixes with letters: 1.1.1k, 1.1.1w, 1.1.1za.</summary>
    public const string LetterSuffix = "letter-suffix";

    /// <summary>Rewrites a published version into the form used for comparison.</summary>
    public static string Normalize(string version, string? scheme)
    {
        ArgumentNullException.ThrowIfNull(version);
        switch (scheme)
        {
            case PythonInstaller when version.Split('.') is { Length: 4 } parts && TryNumber(parts[2], out var build) && build >= 100:
                return $"{parts[0]}.{parts[1]}.{build / 1000}";
            case DashBuild:
                return version.Replace('-', '.');
            case LetterSuffix:
                var number = version.TrimEnd(Letters);
                return number.Length is 0 || number.Length == version.Length || !char.IsDigit(number[^1])
                    ? version
                    : $"{number}.{version[number.Length..].Aggregate(0, (sum, c) => (sum * 27) + (c - 'a' + 1))}";
            default:
                return version;
        }
    }

    /// <summary>The lowest and highest version the installed record could mean. They differ only when it drops a part.</summary>
    public static (string Lowest, string Highest) ReadInstalled(string version, string? scheme)
    {
        var clean = Normalize(version, scheme);
        return scheme == ZoomInstaller && clean.Split('.') is { Length: 3 } parts && TryNumber(parts[2], out var build) && build >= 1000
            ? ($"{parts[0]}.{parts[1]}.0", $"{parts[0]}.{parts[1]}.999")
            : (clean, clean);
    }

    private static readonly char[] Letters = [.. "abcdefghijklmnopqrstuvwxyz"];

    private static bool TryNumber(string text, out int number) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number);
}

public sealed record HoleEvaluation(List<VulnerabilityAdvisoryMatch> Matches, HoleCoverage Coverage);
