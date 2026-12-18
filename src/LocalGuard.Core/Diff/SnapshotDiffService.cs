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

        foreach (var (key, curr) in currApps)
        {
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
            if (!currApps.ContainsKey(key))
            {
                removed.Add(prev);
            }
        }

        var prevFindingKeys = previous.Findings.Select(FindingKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var currFindingKeys = current.Findings.Select(FindingKey).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var newFindings = current.Findings.Where(f => !prevFindingKeys.Contains(FindingKey(f))).ToList();
        var resolvedFindings = previous.Findings.Where(f => !currFindingKeys.Contains(FindingKey(f))).ToList();

        return new SnapshotDiff
        {
            PreviousTimestampUtc = previous.TimestampUtc,
            CurrentTimestampUtc = current.TimestampUtc,
            AddedApplications = added.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            RemovedApplications = removed.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            UpdatedApplications = updated.OrderBy(u => u.Name, StringComparer.OrdinalIgnoreCase).ToList(),
            NewFindings = newFindings,
            ResolvedFindings = resolvedFindings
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

    private static string FindingKey(DiagnosticFinding f) =>
        $"{f.RuleId}|{f.Title}";

    private static string NormalizeVersion(string? version) =>
        string.IsNullOrWhiteSpace(version) ? string.Empty : version.Trim().TrimStart('v', 'V');
}
