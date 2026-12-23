using System.Text.RegularExpressions;

namespace LocalGuard.Core.Manifests;

/// <summary>
/// Which entries of a setup list may be installed. A list can come from anywhere, so it carries only a source and a name, never a command
/// or an address, and each name must have exactly the form its source uses.
/// </summary>
public static partial class WorkstationManifestService
{
    [GeneratedRegex(@"^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*\z", RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NpmIdRegex();

    [GeneratedRegex(@"^([a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*\z", RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ScoopIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\z", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NativeIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PyPiOrCrateIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*(/[A-Za-z0-9][A-Za-z0-9._+-]*){0,2}\z", RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex HomebrewIdRegex();

    public static bool CanInstall(string? source, string? packageId)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(packageId)) return false;
        var id = packageId.Trim();
        if (id.Length > 128 || id.StartsWith('-') || id.Contains("..", StringComparison.Ordinal)) return false;
        return source.Split(':')[0].Trim().ToLowerInvariant() switch
        {
            "winget" or "chocolatey" => NativeIdRegex().IsMatch(id),
            "npm" or "pnpm" => NpmIdRegex().IsMatch(id),
            "scoop" => ScoopIdRegex().IsMatch(id),
            "pip" or "pipx" or "uv" or "dotnet-tool" or "cargo" => PyPiOrCrateIdRegex().IsMatch(id),
            "homebrew" => !id.EndsWith(".rb", StringComparison.OrdinalIgnoreCase) && HomebrewIdRegex().IsMatch(id),
            _ => false
        };
    }
}
