using LocalGuard.Core.Advisories;
using System.Globalization;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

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

    /// <summary>The plan with everything the user chose on this PC. The Updates page and the reports both use it, so they always agree.</summary>
    public static MaintenancePlan ForThisPc(DeviceScanSnapshot snapshot, LocalGuardDb db)
    {
        ArgumentNullException.ThrowIfNull(db);
        return BuildPlan(snapshot, db.GetUpdateChoices(), db.GetExcludedPackageIds(), db.GetPinnedPackages(), db.GetSkippedVersions(), holds: db.GetUpdateHoldRules(), leftOutSources: db.GetUpdateSourcesLeftOut());
    }

    public static MaintenancePlan BuildPlan(
        DeviceScanSnapshot snapshot,
        UpdateChoices choices,
        IReadOnlyCollection<string>? excludedPackageIds = null,
        IReadOnlyCollection<PinnedPackageRecord>? pinnedPackages = null,
        IReadOnlyCollection<SkippedVersionRecord>? skippedVersions = null,
        IReadOnlyCollection<string>? onlySources = null,
        UpdateHoldRules? holds = null,
        IReadOnlyCollection<string>? leftOutSources = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(choices);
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

        var plan = new MaintenancePlan { Choices = choices };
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
                planItem.Reason = $"{SourceNames.Of(srcPrefix)} is not part of this run.";
            }
            else if (leftOutSources?.Contains(srcPrefix, StringComparer.OrdinalIgnoreCase) == true)
            {
                planItem.Disposition = PlanItemDisposition.ExcludedByUser;
                planItem.Reason = $"You turned off updates from {SourceNames.Of(srcPrefix)}.";
            }
            else if (excluded.Contains(trimmedId) || excluded.Contains(item.Name.Trim()))
            {
                planItem.Disposition = PlanItemDisposition.ExcludedByUser;
                planItem.Reason = "You chose never to update it.";
            }
            else if (pinnedByKey.TryGetValue(normKey, out var pinMatch) ||
                     pinnedById.TryGetValue(trimmedId, out pinMatch))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"You chose to stay at version {(string.IsNullOrWhiteSpace(pinMatch.PinnedVersion) ? item.CurrentVersion : pinMatch.PinnedVersion)}.";
            }
            else if ((skippedByKey.TryGetValue(normKey, out var skipMatch) || skippedById.TryGetValue(trimmedId, out skipMatch)) &&
                     NormalizeVersion(skipMatch.SkippedVersion).Equals(NormalizeVersion(item.AvailableVersion), StringComparison.OrdinalIgnoreCase))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"You skipped version {skipMatch.SkippedVersion}. The next one is offered again.";
            }
            else if ((item.IsPreRelease || VersionStabilityFilter.IsPreReleaseVersion(item.AvailableVersion, item.Source)) &&
                     !choices.IncludePreviews)
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = $"Version {item.AvailableVersion} is not finished yet. To get such versions too, turn on preview versions in Settings.";
            }
            else if (item.IsTruncated)
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = "Its source cut off the name or the version, so LocalGuard cannot tell for certain which update this is.";
            }
            else if (!IsAnotherPython(item, snapshot.SoftwareInventory.Applications) && overlapSuppressedKeys.TryGetValue(normKey, out var overlapOwner))
            {
                planItem.Disposition = PlanItemDisposition.SkippedOverlap;
                planItem.Reason = $"The same copy of {overlapOwner.Canonical} gets its updates from {SourceNames.Of(overlapOwner.PreferredManager)}.";
            }
            else if (!IsAnotherPython(item, snapshot.SoftwareInventory.Applications) && (onlySet is null || onlySet.Contains("WinGet")) &&
                     srcPrefix.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase) &&
                     chocoCanonicalById.TryGetValue(trimmedId, out var canonical) &&
                     wingetCanonicalIds.Contains(canonical))
            {
                planItem.Disposition = PlanItemDisposition.SkippedOverlap;
                planItem.Reason = "The same app gets its updates from WinGet.";
            }
            else if (choices.Scope == UpdateScope.SecurityOnly &&
                     !IsSecurityRelevantUpdate(item, advisoryMatchedProducts))
            {
                planItem.Disposition = PlanItemDisposition.SkippedByPolicy;
                planItem.Reason = "Not a known security fix, and you chose to install only security fixes.";
            }
            else if (holds.Check(item, snapshot.SecurityPosture.AdvisoryMatches ?? []) is { } hold)
            {
                (planItem.Disposition, planItem.Reason) = hold;
            }
            else if (item.IsBlockedByRunningProcess)
            {
                planItem.Disposition = PlanItemDisposition.DeferredByLock;
                planItem.Reason = item.BlockingReason;
            }
            else
            {
                planItem.Disposition = PlanItemDisposition.WillUpdate;
                planItem.Reason = item.Id.Equals("Microsoft.PowerShell", StringComparison.OrdinalIgnoreCase)
                    ? "Ready to install. Goes first, because other tools use it."
                    : "Ready to install.";
            }

            plan.Items.Add(planItem);
        }

        return plan;
    }

    /// <summary>
    /// Python 3.13 and 3.14 stand side by side, so the updates of one do nothing for the other.
    /// Windows has to list this version too: a package manager can still remember one that is long gone, and an update would install it again.
    /// </summary>
    private static bool IsAnotherPython(PendingUpdateItem item, List<InstalledApplication> apps)
    {
        if (LineOf(item.CurrentVersion) is not { } line) return false;
        var pythons = apps.FindAll(a => a.CanonicalId == "python");
        return pythons.Exists(a => a.PackageId == item.Id && IsFrom(a, item.Source)) &&
               !pythons.Exists(a => IsFrom(a, "WinGet") && LineOf(a.Version) == line) &&
               pythons.Exists(a => !IsFrom(a, "WinGet") && !IsFrom(a, "Chocolatey") && LineOf(a.Version) == line);

        static string? LineOf(string version) => version.Split('.') is [var major, var minor, ..] ? $"{major}.{minor}" : null;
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

    /// <summary>What was asked for by name but does not exist, such as a typing mistake. Otherwise nothing would be updated, without a word.</summary>
    public static List<string> UnknownSources(IEnumerable<string> asked, IEnumerable<string> known)
    {
        var names = new HashSet<string>(known, StringComparer.OrdinalIgnoreCase);
        return [.. asked.Where(a => !names.Contains(NormalizeSourcePrefix(a)))];
    }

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
}
