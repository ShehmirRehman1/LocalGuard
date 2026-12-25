using LocalGuard.Core.Identity;
using System.Text.RegularExpressions;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

/// <summary>
/// Judges apps that no source knows for certain. WinGet often has an app with the same name, but a name alone proves nothing:
/// it can be another maker's app, or an older branch that would replace a newer version.
/// </summary>
public static partial class UncoveredApps
{
    [GeneratedRegex(@"\s*\((x64|x86|arm64|64-bit|32-bit)[^)]*\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 500)]
    private static partial Regex Architecture();

    [GeneratedRegex(@"\s+(version\s+)?v?\d+(\.\d+)+\S*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 500)]
    private static partial Regex TrailingVersion();

    public static string CleanName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return TrailingVersion().Replace(Architecture().Replace(name, string.Empty).Trim(), string.Empty).Trim();
    }

    /// <summary>Another source, such as Chocolatey, may already take care of the app.</summary>
    public static bool IsCoveredElsewhere(InstalledApplication app, IReadOnlyList<InstalledApplication> all)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(all);
        var name = CleanName(app.Name);
        if (name.Equals("LocalGuard", StringComparison.OrdinalIgnoreCase)) return true; // it looks for its own updates
        return all.Any(other => !other.Source.Equals(app.Source, StringComparison.OrdinalIgnoreCase) &&
            ((!string.IsNullOrWhiteSpace(app.CanonicalId) && app.CanonicalId.Equals(other.CanonicalId, StringComparison.OrdinalIgnoreCase)) ||
             name.Equals(CleanName(other.Name), StringComparison.OrdinalIgnoreCase) ||
             // "Microsoft OneDrive" is Microsoft.OneDrive
             (other.PackageId?.Contains('.', StringComparison.Ordinal) == true && AppNameKey.Of(name) == AppNameKey.Of(other.PackageId))));
    }

    // 1.1.1k and 1.1.1w have the same numbers but are different versions
    private static string LettersAfterNumbers(string version) => string.Concat(version.Where((c, i) => char.IsAsciiLetter(c) && i > 0 && char.IsAsciiDigit(version[i - 1])));

    public static UncoveredReason Judge(string installedVersion, string? publisher, string offeredId, string offeredVersion)
    {
        ArgumentNullException.ThrowIfNull(offeredId);
        var maker = offeredId.Split('.')[0];
        var publisherWords = (publisher ?? string.Empty).Split([' ', ',', '.'], StringSplitOptions.RemoveEmptyEntries);
        var isSameMaker = publisherWords.Contains(maker, StringComparer.OrdinalIgnoreCase) || string.Concat(publisherWords).Equals(maker, StringComparison.OrdinalIgnoreCase);
        if (!isSameMaker) return UncoveredReason.OtherMaker;
        if (!LooseVersion.TryCompare(installedVersion, offeredVersion, out var order)) return UncoveredReason.VersionUnreadable;
        if (order == 0 && !LettersAfterNumbers(installedVersion).Equals(LettersAfterNumbers(offeredVersion), StringComparison.OrdinalIgnoreCase)) return UncoveredReason.VersionUnreadable;
        if (order >= 0) return UncoveredReason.UpToDate;

        // Windows often shows a shorter number: 2026.2 can be 2026.2.3.7, so this says nothing about which one is newer
        return offeredVersion.StartsWith($"{installedVersion}.", StringComparison.OrdinalIgnoreCase) ? UncoveredReason.VersionUnreadable : UncoveredReason.NewerExists;
    }
}
