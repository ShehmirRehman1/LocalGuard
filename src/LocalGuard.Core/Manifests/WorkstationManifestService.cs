using System.Text.Json;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Manifests;

/// <summary>
/// Builds, parses, and diffs portable workstation software manifests (`localguard.manifest.v1`)
/// for known-good baseline tracking and cross-machine software restoration.
/// </summary>
public static partial class WorkstationManifestService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static WorkstationManifest CreateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var packages = snapshot.SoftwareInventory.Applications
            .Where(a => !string.Equals(a.Source, "WindowsRegistry", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(a.Source, "macOSApplications", StringComparison.OrdinalIgnoreCase))
            .Select(a =>
            {
                var id = string.IsNullOrWhiteSpace(a.PackageId) ? a.Name : a.PackageId!;
                return new ManifestPackageEntry
                {
                    Source = a.Source,
                    Id = id,
                    Name = a.Name,
                    Version = a.Version,
                    CanonicalId = a.CanonicalId,
                    CanAutoInstall = CanInstall(a.Source, id)
                };
            })
            .OrderBy(p => p.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Id, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new WorkstationManifest
        {
            Schema = "localguard.manifest.v1",
            GeneratedUtc = DateTimeOffset.UtcNow,
            Platform = snapshot.OsInfo.Platform,
            OsEdition = snapshot.OsInfo.Edition,
            Architecture = snapshot.OsInfo.Architecture,
            DetectedManagers = [.. snapshot.SoftwareInventory.DetectedManagers],
            WslDistros = snapshot.SoftwareInventory.WslDistros.Select(w => w.Name).ToList(),
            Packages = packages,
            ManualApps = [.. ManualAppsOf(snapshot.SoftwareInventory).Select(a => new ManualApp { Name = UncoveredApps.CleanName(a.Name), Version = a.Version, Publisher = a.Publisher ?? string.Empty }).DistinctBy(a => a.Name, StringComparer.OrdinalIgnoreCase).OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)]
        };
    }

    /// <summary>Apps only Windows itself lists. No source can install them, so on a new PC the person must get them from their makers.</summary>
    private static IEnumerable<InstalledApplication> ManualAppsOf(SoftwareInventory inventory) => inventory.Applications.Where(a =>
        a.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(a.Name) && !UncoveredApps.IsCoveredElsewhere(a, inventory.Applications));

    public static string SerializeManifest(WorkstationManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return SecretRedactor.Redact(JsonSerializer.Serialize(manifest, JsonOptions));
    }

    public static WorkstationManifest? ParseManifestJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            var manifest = JsonSerializer.Deserialize<WorkstationManifest>(json, JsonOptions);
            if (manifest is null ||
                !string.Equals(manifest.Schema, "localguard.manifest.v1", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            manifest.DetectedManagers ??= [];
            manifest.WslDistros ??= [];
            manifest.Packages ??= [];
            manifest.ManualApps = [.. (manifest.ManualApps ?? []).Where(a => !string.IsNullOrWhiteSpace(a?.Name))];

            var validPackages = new List<ManifestPackageEntry>();
            foreach (var pkg in manifest.Packages)
            {
                if (pkg is null || string.IsNullOrWhiteSpace(pkg.Source) || string.IsNullOrWhiteSpace(pkg.Id))
                    continue;

                pkg.Source = pkg.Source.Trim();
                pkg.Id = pkg.Id.Trim();
                pkg.Name = string.IsNullOrWhiteSpace(pkg.Name) ? pkg.Id : pkg.Name.Trim();
                pkg.Version ??= string.Empty;
                pkg.CanAutoInstall = CanInstall(pkg.Source, pkg.Id);
                validPackages.Add(pkg);
            }
            manifest.Packages = validPackages;

            return manifest;
        }
        catch (JsonException)
        {
            // Quiet: the caller tells the person that this is not a manifest
            return null;
        }
    }

    public static ManifestDriftReport Compare(
        WorkstationManifest baseline,
        SoftwareInventory currentInventory,
        string baselineName = "Baseline")
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(currentInventory);

        var currentPackageManaged = currentInventory.Applications
            .Where(a => !string.Equals(a.Source, "WindowsRegistry", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(a.Source, "macOSApplications", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var report = new ManifestDriftReport
        {
            BaselineName = baselineName,
            BaselineCreatedUtc = baseline.GeneratedUtc
        };

        var matchedCurrentIndices = new HashSet<int>();

        foreach (var basePkg in baseline.Packages ?? [])
        {
            var matchIndex = FindMatchingInstalledIndex(basePkg, currentPackageManaged, matchedCurrentIndices);
            if (matchIndex < 0)
            {
                report.MissingPackages.Add(new ManifestPackageEntry
                {
                    Source = basePkg.Source,
                    Id = basePkg.Id,
                    Name = basePkg.Name,
                    Version = basePkg.Version,
                    CanonicalId = basePkg.CanonicalId,
                    CanAutoInstall = CanInstall(basePkg.Source, basePkg.Id)
                });
                continue;
            }

            matchedCurrentIndices.Add(matchIndex);
            var installed = currentPackageManaged[matchIndex];

            if (!string.Equals(NormalizeVersion(basePkg.Version), NormalizeVersion(installed.Version), StringComparison.OrdinalIgnoreCase))
            {
                report.VersionDrifts.Add(new ManifestVersionDrift
                {
                    Source = installed.Source,
                    Id = string.IsNullOrWhiteSpace(installed.PackageId) ? installed.Name : installed.PackageId!,
                    Name = installed.Name,
                    BaselineVersion = basePkg.Version,
                    CurrentVersion = installed.Version
                });
            }
            else
            {
                report.MatchingCount++;
            }
        }

        for (var i = 0; i < currentPackageManaged.Count; i++)
        {
            if (matchedCurrentIndices.Contains(i)) continue;
            var extra = currentPackageManaged[i];
            var extraId = string.IsNullOrWhiteSpace(extra.PackageId) ? extra.Name : extra.PackageId!;
            report.ExtraPackages.Add(new ManifestPackageEntry
            {
                Source = extra.Source,
                Id = extraId,
                Name = extra.Name,
                Version = extra.Version,
                CanonicalId = extra.CanonicalId,
                CanAutoInstall = CanInstall(extra.Source, extraId)
            });
        }

        var namesHere = currentInventory.Applications.Select(a => UncoveredApps.CleanName(a.Name)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        report.MissingManualApps.AddRange(baseline.ManualApps.Where(a => !namesHere.Contains(UncoveredApps.CleanName(a.Name))));
        return report;
    }

    private static int FindMatchingInstalledIndex(
        ManifestPackageEntry basePkg,
        List<InstalledApplication> current,
        HashSet<int> alreadyMatched)
    {
        for (var i = 0; i < current.Count; i++)
        {
            if (alreadyMatched.Contains(i)) continue;
            var app = current[i];
            var appId = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId!;
            if (app.Source.Equals(basePkg.Source, StringComparison.OrdinalIgnoreCase) &&
                appId.Equals(basePkg.Id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        if (!string.IsNullOrWhiteSpace(basePkg.CanonicalId))
        {
            for (var i = 0; i < current.Count; i++)
            {
                if (alreadyMatched.Contains(i)) continue;
                if (!string.IsNullOrWhiteSpace(current[i].CanonicalId) &&
                    current[i].CanonicalId!.Equals(basePkg.CanonicalId, StringComparison.OrdinalIgnoreCase))
                {
                    return i;
                }
            }
        }

        return -1;
    }

    private static string NormalizeVersion(string? v) =>
        string.IsNullOrWhiteSpace(v) ? string.Empty : v.Trim().TrimStart('v', 'V');
}
