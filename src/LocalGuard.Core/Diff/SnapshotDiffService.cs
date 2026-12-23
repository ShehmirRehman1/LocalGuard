using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Diff;

public static class SnapshotDiffService
{
    public static SnapshotDiff Compare(DeviceScanSnapshot previous, DeviceScanSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);

        var prevApps = BuildIndexedAppMap(previous.SoftwareInventory.Applications);
        var currApps = BuildIndexedAppMap(current.SoftwareInventory.Applications);

        var added = new List<InstalledApplication>();
        var updated = new List<VersionChange>();
        var removed = new List<InstalledApplication>();

        // An app list that could not be read in one of the scans says nothing about what was installed or removed
        var unread = FindUnreadSources(previous).Concat(FindUnreadSources(current)).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var (key, curr) in currApps)
        {
            if (unread.Contains(SourceId(curr))) continue;
            if (!prevApps.TryGetValue(key, out var prev))
            {
                added.Add(curr);
            }
            else if (!string.Equals(NormalizeVersion(prev.Version), NormalizeVersion(curr.Version), StringComparison.OrdinalIgnoreCase))
            {
                updated.Add(new VersionChange
                {
                    Name = curr.Name,
                    Source = curr.Source,
                    PreviousVersion = prev.Version,
                    CurrentVersion = curr.Version
                });
            }
        }

        foreach (var (key, prev) in prevApps)
        {
            if (!currApps.ContainsKey(key) && !unread.Contains(SourceId(prev)))
            {
                removed.Add(prev);
            }
        }

        var prevFindingKeys = previous.Findings.Select(FindingKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var currFindingKeys = current.Findings.Select(FindingKey).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var newFindings = current.Findings.Where(f => !prevFindingKeys.Contains(FindingKey(f))).ToList();
        var gone = previous.Findings.Where(f => !currFindingKeys.Contains(FindingKey(f))).ToLookup(f => FindOutage(current, f) is null);
        var notComparable = unread.Select(source => $"Apps from {source}: the list could not be read in one of the two scans.")
            .Concat(gone[false].Select(f => $"{f.Title}: not checked this time, so it may still be there."))
            .ToList();

        return new SnapshotDiff
        {
            PreviousTimestampUtc = previous.TimestampUtc,
            CurrentTimestampUtc = current.TimestampUtc,
            AddedApplications = added.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            RemovedApplications = removed.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            UpdatedApplications = updated.OrderBy(u => u.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            NewFindings = newFindings,
            ResolvedFindings = [.. gone[true]],
            NotComparable = notComparable
        };
    }

    private static Dictionary<string, InstalledApplication> BuildIndexedAppMap(IReadOnlyList<InstalledApplication> apps)
    {
        var map = new Dictionary<string, InstalledApplication>(StringComparer.OrdinalIgnoreCase);
        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in apps.OrderBy(a => a.Source, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.Version, StringComparer.OrdinalIgnoreCase))
        {
            var baseKey = AppKey(app);
            var idx = counts.TryGetValue(baseKey, out var n) ? n : 0;
            counts[baseKey] = idx + 1;
            var uniqueKey = idx == 0 ? baseKey : $"{baseKey}#{idx}";
            map[uniqueKey] = app;
        }

        return map;
    }

    private static string AppKey(InstalledApplication app)
    {
        var idOrName = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId!;
        return $"{app.Source}|{idOrName.Trim()}";
    }

    /// <summary>The check that would have found this again but gave no full answer, or null when the problem is really gone.</summary>
    private static CheckRecord? FindOutage(DeviceScanSnapshot scan, DiagnosticFinding finding) =>
        ScanCheckCatalog.ForRule(finding.RuleId) is { } check
            ? scan.Coverage.Checks.Find(c => c.Id == check.Id && (c.IsGap || c.Outcome == CheckOutcome.Skipped))
            : null;

    private static IEnumerable<string> FindUnreadSources(DeviceScanSnapshot scan) => scan.Coverage.Checks
        .Where(c => c.IsGap && (c.Id.StartsWith(ScanCheckCatalog.SoftwarePrefix, StringComparison.Ordinal) || c.Id == "software.windows-list"))
        .Select(c => c.Id == "software.windows-list" ? "WindowsRegistry" : c.Id[ScanCheckCatalog.SoftwarePrefix.Length..]);

    private static string SourceId(InstalledApplication app) => app.Source.Split(':')[0].Trim();

    private static string FindingKey(DiagnosticFinding f) =>
        $"{f.RuleId}|{f.Title}";

    private static string NormalizeVersion(string? version) =>
        string.IsNullOrWhiteSpace(version) ? string.Empty : version.Trim().TrimStart('v', 'V');
}
