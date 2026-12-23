using LocalGuard.Core.Advisories;
using System.Globalization;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

public static class UpdatePlanner
{
    private static readonly HashSet<string> KnownSecurityIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft.PowerShell",
        "Git.Git",
        "git",
        "OpenSSH",
        "Microsoft.OpenSSH",
        "OpenSSL",
        "ShiningLight.OpenSSL",
        "PuTTY.PuTTY",
        "putty",
        "7zip.7zip",
        "7zip",
        "WiresharkFoundation.Wireshark",
        "cURL.cURL",
        "curl"
    };

    public static MaintenancePlan BuildPlan(
        DeviceScanSnapshot snapshot,
        MaintenanceProfile profile,
        IReadOnlyCollection<string>? excludedPackageIds = null,
        IReadOnlyCollection<PinnedPackageRecord>? pinnedPackages = null,
        IReadOnlyCollection<SkippedVersionRecord>? skippedVersions = null,
        IReadOnlyCollection<string>? onlySources = null,
        UpdateHoldRules? holds = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        holds ??= new UpdateHoldRules();

        var excluded = new HashSet<string>(excludedPackageIds ?? [], StringComparer.OrdinalIgnoreCase);
        var onlySet = onlySources is { Count: > 0 }
            ? new HashSet<string>(onlySources.Select(NormalizeSourcePrefix), StringComparer.OrdinalIgnoreCase)
            : null;

        var pinnedByKey = (pinnedPackages ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p.PackageId))
            .GroupBy(p => $"{NormalizeSourcePrefix(p.Source)}|{p.PackageId.Trim()}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var pinnedById = (pinnedPackages ?? [])
            .Where(p => string.IsNullOrWhiteSpace(p.Source) && !string.IsNullOrWhiteSpace(p.PackageId))
            .GroupBy(p => p.PackageId.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var skippedByKey = (skippedVersions ?? [])
            .Where(s => !string.IsNullOrWhiteSpace(s.PackageId))
            .GroupBy(s => $"{NormalizeSourcePrefix(s.Source)}|{s.PackageId.Trim()}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var skippedById = (skippedVersions ?? [])
            .Where(s => string.IsNullOrWhiteSpace(s.Source) && !string.IsNullOrWhiteSpace(s.PackageId))
            .GroupBy(s => s.PackageId.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var advisoryMatchedProducts = (snapshot.SecurityPosture.AdvisoryMatches ?? [])
            .SelectMany(m => new[] { m.ProductName, m.PackageId })
            .OfType<string>()
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var overlapSuppressedKeys = BuildOverlapSuppressedMap(snapshot, onlySet);

        var wingetCanonicalIds = snapshot.SoftwareInventory.Applications
            .Where(a => a.Source.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(a.CanonicalId))
            .Select(a => a.CanonicalId!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var chocoCanonicalById = snapshot.SoftwareInventory.Applications
            .Where(a => a.Source.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(a.PackageId) &&
                        !string.IsNullOrWhiteSpace(a.CanonicalId))
            .GroupBy(a => a.PackageId!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().CanonicalId!, StringComparer.OrdinalIgnoreCase);

        var orderedUpdates = snapshot.Updates.PendingUpdates
            .GroupBy(u => $"{NormalizeSourcePrefix(u.Source)}|{u.Id.Trim()}", StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(u => u.Id.Equals("Microsoft.PowerShell", StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(u => u.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(u => u.Source.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase))
            .ThenBy(u => u.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var plan = new MaintenancePlan { Profile = profile };
        var order = 1;

        foreach (var item in orderedUpdates)
        {
            var srcPrefix = NormalizeSourcePrefix(item.Source);
            var trimmedId = item.Id.Trim();
            var normKey = $"{srcPrefix}|{trimmedId}";

            var planItem = new MaintenancePlanItem
            {
                Order = order++,
                Update = item
            };

            if (onlySet is not null && !onlySet.Contains(srcPrefix))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = "Skipped by '--only' ecosystem filter.";
            }
            else if (excluded.Contains(trimmedId) || excluded.Contains(item.Name.Trim()))
            {
                planItem.Disposition = PlanItemDisposition.ExcludedByUser;
                planItem.Reason = "Excluded by user policy.";
            }
            else if (pinnedByKey.TryGetValue(normKey, out var pinMatch) ||
                     pinnedById.TryGetValue(trimmedId, out pinMatch))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"Version pinned by user at {(string.IsNullOrWhiteSpace(pinMatch.PinnedVersion) ? item.CurrentVersion : pinMatch.PinnedVersion)}.";
            }
            else if ((skippedByKey.TryGetValue(normKey, out var skipMatch) || skippedById.TryGetValue(trimmedId, out skipMatch)) &&
                     NormalizeVersion(skipMatch.SkippedVersion).Equals(NormalizeVersion(item.AvailableVersion), StringComparison.OrdinalIgnoreCase))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"Version {skipMatch.SkippedVersion} skipped by user; updates resume automatically on the next newer stable release.";
            }
            else if ((item.IsPreRelease || VersionStabilityFilter.IsPreReleaseVersion(item.AvailableVersion, item.Source)) &&
                     profile != MaintenanceProfile.BleedingEdge)
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"Pre-release version '{item.AvailableVersion}' skipped; LocalGuard targets latest stable releases by default.";
            }
            else if (item.IsTruncated)
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.RequiresReview = true;
                planItem.Reason = "Skipped auto-upgrade: package manager reported a truncated identifier or version (…); verify exact ID manually.";
            }
            else if (profile == MaintenanceProfile.Reproducible)
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = "Reproducible profile keeps all currently pinned versions.";
            }
            else if (overlapSuppressedKeys.TryGetValue(normKey, out var overlapOwner))
            {
                planItem.Disposition = PlanItemDisposition.SkippedOverlap;
                planItem.Reason = $"Skipped in {srcPrefix} because canonical app '{overlapOwner.Canonical}' is owned by preferred manager {overlapOwner.PreferredManager}.";
            }
            else if ((onlySet is null || onlySet.Contains("WinGet")) &&
                     srcPrefix.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase) &&
                     chocoCanonicalById.TryGetValue(trimmedId, out var canonical) &&
                     wingetCanonicalIds.Contains(canonical))
            {
                planItem.Disposition = PlanItemDisposition.SkippedOverlap;
                planItem.Reason = $"Skipped in Chocolatey because canonical app '{canonical}' is also managed by WinGet.";
            }
            else if (profile == MaintenanceProfile.SecurityFirst &&
                     !IsSecurityRelevantUpdate(item, advisoryMatchedProducts))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = "SecurityFirst profile defers non-security feature updates.";
            }
            else if (holds.Check(item, snapshot.SecurityPosture.AdvisoryMatches ?? []) is { } hold)
            {
                (planItem.Disposition, planItem.Reason) = hold;
            }
            else if (item.IsBlockedByRunningProcess)
            {
                planItem.Disposition = PlanItemDisposition.DeferredByLock;
                planItem.Reason = item.BlockingReason ?? "Application process is currently running.";
            }
            else
            {
                planItem.Disposition = PlanItemDisposition.WillUpdate;
                if (profile == MaintenanceProfile.Conservative && IsMajorVersionBump(item.CurrentVersion, item.AvailableVersion))
                {
                    planItem.RequiresReview = true;
                    planItem.Reason = "Approved with review flag: major version upgrade under Conservative profile.";
                }
                else
                {
                    planItem.Reason = item.Id.Equals("Microsoft.PowerShell", StringComparison.OrdinalIgnoreCase)
                        ? "Prioritized PowerShell runtime update."
                        : $"Approved under {profile} profile.";
                }
            }

            plan.Items.Add(planItem);
        }

        return plan;
    }

    private static Dictionary<string, (string Canonical, string PreferredManager)> BuildOverlapSuppressedMap(
        DeviceScanSnapshot snapshot,
        HashSet<string>? onlySet)
    {
        var map = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);

        foreach (var overlap in snapshot.SoftwareInventory.Overlaps)
        {
            if (overlap.Installations.Count < 2) continue;

            // Only these are certain to be one copy that is listed twice. A separate copy, such as one from npm, keeps its holes until it is updated itself
            var listedTwice = overlap.CanonicalId.StartsWith(SoftwareIdentityResolver.SameFolderPrefix, StringComparison.Ordinal)
                ? overlap.Installations
                : overlap.Installations.Where(i => IsFrom(i, "WinGet") || IsFrom(i, "Chocolatey")).ToList();
            var preferred = SelectPreferredInstallation(listedTwice);
            if (preferred is null) continue;

            var preferredManager = NormalizeSourcePrefix(preferred.Source);
            if (onlySet is not null && !onlySet.Contains(preferredManager))
            {
                continue;
            }

            foreach (var inst in listedTwice)
            {
                var instMgr = NormalizeSourcePrefix(inst.Source);
                if (instMgr.Equals(preferredManager, StringComparison.OrdinalIgnoreCase)) continue;

                var pkgId = string.IsNullOrWhiteSpace(inst.PackageId) ? inst.Name : inst.PackageId!;
                if (string.IsNullOrWhiteSpace(pkgId)) continue;

                var key = $"{instMgr}|{pkgId.Trim()}";
                map.TryAdd(key, (overlap.DisplayName, preferredManager));
            }
        }

        return map;
    }

    /// <summary>The copy LocalGuard keeps updating when the same app is installed more than once.</summary>
    public static InstalledApplication? SelectPreferredInstallation(IReadOnlyList<InstalledApplication> installations)
    {
        ArgumentNullException.ThrowIfNull(installations);
        string[] rankOrder = ["WinGet", "MicrosoftStore", "Scoop", "Chocolatey", "Homebrew", "npm", "pnpm", "bun", "pipx", "uv"];
        var manager = rankOrder.FirstOrDefault(m => installations.Any(i => IsFrom(i, m)))
            ?? installations.Select(i => NormalizeSourcePrefix(i.Source)).FirstOrDefault(m => !m.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase));
        if (manager is null) return null;

        return installations
            .Where(i => IsFrom(i, manager))
            .Aggregate((best, next) =>
                LooseVersion.TryCompare(next.Version, best.Version, out var order) && order > 0 ? next : best);
    }

    private static bool IsFrom(InstalledApplication app, string manager) =>
        NormalizeSourcePrefix(app.Source).Equals(manager, StringComparison.OrdinalIgnoreCase);

    internal static string NormalizeSourcePrefix(string? source)
    {
        if (string.IsNullOrWhiteSpace(source)) return string.Empty;
        var colon = source.IndexOf(':');
        return (colon >= 0 ? source[..colon] : source).Trim();
    }

    private static string NormalizeVersion(string? version) =>
        string.IsNullOrWhiteSpace(version) ? string.Empty : version.Trim().TrimStart('v', 'V');

    private static bool IsSecurityRelevantUpdate(PendingUpdateItem item, HashSet<string> advisoryMatchedProducts) =>
        item.Source.Equals("WindowsUpdate", StringComparison.OrdinalIgnoreCase) ||
        item.Source.Equals("macOSSoftwareUpdate", StringComparison.OrdinalIgnoreCase) ||
        KnownSecurityIds.Contains(item.Id.Trim()) ||
        UpdateHoldRules.IsBrowser(item.Id) ||
        advisoryMatchedProducts.Contains(item.Name) ||
        advisoryMatchedProducts.Contains(item.Id) ||
        HasWholeWord(item.Name, "Security") ||
        HasWholeWord(item.Name, "Defender") ||
        HasWholeWord(item.Name, "Antivirus");

    private static bool HasWholeWord(string text, string word)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var idx = text.IndexOf(word, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return false;
        var leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
        var rightIdx = idx + word.Length;
        var rightOk = rightIdx == text.Length || !char.IsLetterOrDigit(text[rightIdx]);
        return leftOk && rightOk;
    }

    private static bool IsMajorVersionBump(string current, string available)
    {
        var currMajor = ExtractLeadingLong(current);
        var availMajor = ExtractLeadingLong(available);
        return currMajor.HasValue && availMajor.HasValue && availMajor.Value > currMajor.Value;
    }

    private static long? ExtractLeadingLong(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var clean = text.Trim().TrimStart('v', 'V');
        var digits = new string(clean.TakeWhile(char.IsDigit).ToArray());
        return long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
    }
}
