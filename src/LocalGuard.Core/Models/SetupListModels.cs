namespace LocalGuard.Core.Models;

/// <summary>An app from a setup list that no source can install, so the person has to get it from its maker.</summary>
public sealed class ManualApp
{
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
}

/// <summary>How the installation of one app from a setup list ended.</summary>
public sealed record SetupResult(ManifestPackageEntry App, bool Succeeded, string Details);
