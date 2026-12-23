using System.Globalization;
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

        var (newFindings, goneFindings) = CompareFindings(previous.Findings, current.Findings);
        var gone = goneFindings.ToLookup(f => FindOutage(current, f) is null);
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

    /// <summary>
    /// Pairs the findings of the same rule. "5 updates wait" and "6 updates wait" are one problem that grew, not one that went away and a new one.
    /// </summary>
    private static (List<DiagnosticFinding> New, List<DiagnosticFinding> Gone) CompareFindings(List<DiagnosticFinding> previous, List<DiagnosticFinding> current)
    {
        var added = new List<DiagnosticFinding>();
        var before = previous.ToList();
        var changed = new List<DiagnosticFinding>();
        foreach (var now in current)
        {
            var same = before.FindIndex(f => IsSameRule(f, now) && f.Title.Equals(now.Title, StringComparison.OrdinalIgnoreCase));
            if (same >= 0) before.RemoveAt(same);
            else changed.Add(now);
        }

        foreach (var now in changed)
        {
            var match = before.FindIndex(f => IsSameRule(f, now));
            if (match < 0 || LeadingNumber(now.Title) > LeadingNumber(before[match].Title)) added.Add(now);
            if (match >= 0) before.RemoveAt(match);
        }

        return (added, before);
    }

    private static bool IsSameRule(DiagnosticFinding first, DiagnosticFinding second) => first.RuleId.Equals(second.RuleId, StringComparison.OrdinalIgnoreCase);

    private static long? LeadingNumber(string title) =>
        long.TryParse(string.Concat(title.TakeWhile(char.IsAsciiDigit)), NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : null;

    private static string NormalizeVersion(string? version) =>
        string.IsNullOrWhiteSpace(version) ? string.Empty : version.Trim().TrimStart('v', 'V');
}
