using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;

namespace LocalGuard.Core.Reports;

/// <summary>What a finding is about, one by one. A sentence that names twenty things with commas between them helps nobody.</summary>
public static class TodoThings
{
    /// <summary>Empty when the finding is about one thing, which its title names.</summary>
    public static IReadOnlyList<TodoThing> Of(DiagnosticFinding finding, DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentNullException.ThrowIfNull(scan);
        var (security, network, hardware, diagnostics) = (scan.SecurityPosture, scan.Network, scan.HardwareInfo, scan.Diagnostics);
        const string overlap = "software.overlap.";
        return finding.RuleId switch
        {
            "hardware.reliability.crashes" => Crashes(hardware.RecentCrashes),
            "hardware.reliability.unexpected-shutdowns" => [.. hardware.UnexpectedShutdownEvents.OrderByDescending(e => e.TimestampUtc).Select(e => new TodoThing(When(e.TimestampUtc)))],
            "hardware.drivers.unsigned" => [.. hardware.Drivers.Where(d => d.IsSigned == false).Select(d => new TodoThing(d.DeviceName, d.Provider ?? string.Empty))],
            "security.startup.unusual" => [.. security.StartupEntries.Where(s => s.IsUnusual).Select(s => new TodoThing(s.Name, s.Location))],
            "security.startup.unsigned" => [.. security.StartupEntries.Where(s => s is { IsAuthenticodeSigned: false, IsUnusual: false, IsSwitchedOff: false }).Select(s => new TodoThing(s.Name))],
            "security.services.unsigned" => [.. security.ThirdPartyServices.Where(s => s.IsAuthenticodeSigned == false).Select(s => new TodoThing(s.DisplayName))],
            "security.extensions.outside-store" => [.. security.BrowserExtensions.Where(e => e.IsOutsideStore && e.IsOn != false).Select(e => new TodoThing(e.Name, e.Browser))],
            "security.network.exposed-listeners" => [.. security.NetworkListeners.Where(l => l.IsExposedExternally).GroupBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).Select(g => new TodoThing(g.Key, Words.Count(g.Select(l => l.Port).Distinct().Count(), "port")))],
            "security.hosts.custom-entries" => [.. security.CustomHostsEntries.Select(e => new TodoThing(e))],
            "network.doors.gone" => [.. network.Doors.Where(d => d.IsGone).Select(OfDoor)],
            "network.doors.new" => [.. network.Doors.Where(d => d.IsNew).Select(OfDoor)],
            "diagnostics.path.shadowing" => [.. diagnostics.CommandShadows.Select(s => new TodoThing(s.Command, $"{s.ShadowedPaths.Count + 1} copies"))],
            "diagnostics.path.missing" => [.. diagnostics.MissingPathDirectories.Select(d => new TodoThing(d))],
            "diagnostics.env.proxy-blockers" => [.. diagnostics.BrokenEnvVars.Select(e => new TodoThing(e.Name, e.Reason))],
            "diagnostics.process.locks" => [.. diagnostics.RunningLockProcesses.DistinctBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase).Select(p => new TodoThing(p.ProcessName))],
            "maintenance.cache.large" => [.. diagnostics.CacheFootprints.Where(c => c is { IsSafeCache: true, Exists: true, SizeMb: >= 1 }).OrderByDescending(c => c.SizeMb).Select(c => new TodoThing(c.Category, SizeText.OfMb(c.SizeMb!.Value)))],
            var id when id.StartsWith(overlap, StringComparison.Ordinal) => scan.SoftwareInventory.Overlaps.Find(o => DiagnosticRuleEngine.RuleIdOf(o) == id) is { } twice
                ? [.. twice.Installations.Select(i => new TodoThing($"{SourceNames.Title(i.Source)} {i.Version}".Trim()))] : [],
            _ => []
        };
    }

    /// <summary>The holes by their numbers, those used in attacks first.</summary>
    public static IReadOnlyList<TodoThing> Of(VulnerabilityAdvisoryMatch hole)
    {
        ArgumentNullException.ThrowIfNull(hole);
        return [.. hole.ExploitedCveIds.Select(id => new TodoThing(id, UsedInAttacks)), .. hole.CveIds.Except(hole.ExploitedCveIds, StringComparer.OrdinalIgnoreCase).Select(id => new TodoThing(id))];
    }

    public const string UsedInAttacks = "Used in attacks";

    internal static TodoThing Of(PendingUpdateItem update) => new(update.FriendlyName ?? AppNames.Shown(update.Name), $"{update.CurrentVersion} → {update.AvailableVersion}");

    private static TodoThing OfDoor(FirewallDoor door) => new(door.Name, door.Openings.Count == 1 ? door.Openings[0] : Words.Count(door.Openings.Count, "opening"));

    private static List<TodoThing> Crashes(List<ReliabilityEvent> crashes) =>
    [
        .. crashes.GroupBy(c => string.IsNullOrWhiteSpace(c.ProductName) ? "Unnamed program" : c.ProductName.Trim(), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new TodoThing(g.Key, g.Count() == 1 ? When(g.First().TimestampUtc) : $"{g.Count()} times, last on {When(g.Max(c => c.TimestampUtc))}"))
    ];

    private static string When(DateTimeOffset time) => time.ToLocalTime().ToString("MMMM d, HH:mm", System.Globalization.CultureInfo.InvariantCulture);
}
