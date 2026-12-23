using System.Text.RegularExpressions;

namespace LocalGuard.Core.Planning;

/// <summary>
/// Enforces latest-stable update discipline by identifying pre-release / canary / RC versions
/// and constructing safe HTTPS upstream package info / release-notes URLs.
/// </summary>
public static partial class VersionStabilityFilter
{
    [GeneratedRegex(@"(?:[-_.](?:alpha|beta|rc|preview|pre|dev|nightly|canary|insiders|snapshot|next|experimental|exp|ea|eap|m\d+|a\d+|b\d+)(?:$|[.\-_0-9])|(?:\d+(?:a|b|rc|dev)\d+)|-\d+(?:$|[.\-]))", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PreReleaseRegex();

    [GeneratedRegex(@"^[A-Za-z0-9@][A-Za-z0-9._/@+\-]*\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePackageLookupIdRegex();

    [GeneratedRegex(@"-(?=\d)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RevisionDashRegex();

    private static readonly HashSet<string> RevisionedSources =
        new(["apt", "dnf", "pacman", "snap", "Flatpak", "Homebrew"], StringComparer.OrdinalIgnoreCase);

    public static bool IsPreReleaseVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;

        // Per SemVer 2.0.0 §10, build metadata after '+' does not denote pre-release
        var trimmed = version.Trim();
        var plusIdx = trimmed.IndexOf('+');
        var coreAndPre = plusIdx >= 0 ? trimmed[..plusIdx] : trimmed;
        if (string.IsNullOrWhiteSpace(coreAndPre)) return false;

        return PreReleaseRegex().IsMatch(coreAndPre);
    }

    /// <summary>
    /// Judges a version by its package manager's own rules. Linux packages and Homebrew end in a packaging revision
    /// ("1.2.3-1"), which in SemVer would mean a pre-release; distributions mark real pre-releases with "~rc1".
    /// </summary>
    public static bool IsPreReleaseVersion(string? version, string? source)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;
        return RevisionedSources.Contains((source ?? string.Empty).Split(':')[0].Trim())
            ? IsPreReleaseVersion(RevisionDashRegex().Replace(version.Replace('~', '.'), "."))
            : IsPreReleaseVersion(version);
    }

    public static string? BuildPackageInfoUrl(string? source, string? packageId)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(packageId)) return null;

        var trimmedId = packageId.Trim();
        if (trimmedId.Length > 160 ||
            trimmedId.StartsWith('-') ||
            trimmedId.Contains("..", StringComparison.Ordinal) ||
            !SafePackageLookupIdRegex().IsMatch(trimmedId))
        {
            return null;
        }

        var cleanId = Uri.EscapeDataString(trimmedId);
        var ecosystem = source.Split(':')[0].ToLowerInvariant();

        switch (ecosystem)
        {
            case "winget":
            {
                var firstDot = trimmedId.IndexOf('.');
                if (firstDot <= 0 || firstDot >= trimmedId.Length - 1)
                {
                    return $"https://winget.run/pkg/{cleanId}";
                }
                var publisher = Uri.EscapeDataString(trimmedId[..firstDot]);
                var pkgName = Uri.EscapeDataString(trimmedId[(firstDot + 1)..]);
                return $"https://winget.run/pkg/{publisher}/{pkgName}";
            }
            case "chocolatey":
                return $"https://community.chocolatey.org/packages/{cleanId}";
            case "npm" or "pnpm" or "bun":
            {
                var escapedPath = EscapeSlashSegments(trimmedId, maxSegments: 2);
                return escapedPath is null ? null : $"https://www.npmjs.com/package/{escapedPath}";
            }
            case "pip" or "pipx" or "uv" or "poetry":
                return $"https://pypi.org/project/{cleanId}/";
            case "cargo":
                return $"https://crates.io/crates/{cleanId}";
            case "dotnet-tool":
                return $"https://www.nuget.org/packages/{cleanId}";
            case "powershellmodule":
                return $"https://www.powershellgallery.com/packages/{cleanId}";
            case "vscode":
                return $"https://marketplace.visualstudio.com/items?itemName={cleanId}";
            case "homebrew":
                return $"https://formulae.brew.sh/formula/{cleanId}";
            case "gem":
                return $"https://rubygems.org/gems/{cleanId}";
            case "composer":
            {
                var escapedPath = EscapeSlashSegments(trimmedId, maxSegments: 2);
                return escapedPath is null ? null : $"https://packagist.org/packages/{escapedPath}";
            }
            default:
                return null;
        }
    }

    private static string? EscapeSlashSegments(string raw, int maxSegments)
    {
        var segments = raw.Split('/');
        if (segments.Length == 0 || segments.Length > maxSegments) return null;
        for (var i = 0; i < segments.Length; i++)
        {
            if (string.IsNullOrWhiteSpace(segments[i]) || segments[i] is "." or "..") return null;
            segments[i] = Uri.EscapeDataString(segments[i]);
        }
        return string.Join('/', segments);
    }
}
