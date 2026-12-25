using System.Reflection;

namespace LocalGuard.Core.Updates;

/// <summary>
/// Single source of truth for the running LocalGuard semantic version, read from assembly metadata
/// compiled from Directory.Build.props.
/// </summary>
public static class AppVersionInfo
{
    private const string FallbackVersion = "1.5.0";

    public static string CurrentVersion { get; } = ReadCurrentVersion();

    private static string ReadCurrentVersion()
    {
        var assembly = typeof(AppVersionInfo).Assembly;
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            var plusIdx = informational.IndexOf('+', StringComparison.Ordinal);
            var clean = (plusIdx >= 0 ? informational[..plusIdx] : informational).Trim();
            if (clean.StartsWith('v') || clean.StartsWith('V'))
            {
                clean = clean[1..];
            }
            if (!string.IsNullOrWhiteSpace(clean))
            {
                return clean;
            }
        }

        var version = assembly.GetName().Version;
        if (version is not null)
        {
            var patch = Math.Max(0, version.Build);
            return $"{version.Major}.{version.Minor}.{patch}";
        }

        return FallbackVersion;
    }
}
