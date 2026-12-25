using System.Globalization;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;

namespace LocalGuard.Core.Coverage;

/// <summary>What a check read, one by one. "520 things read" alone proves nothing to anybody.</summary>
public static class ReadThings
{
    /// <summary>Empty when the check read a state and not a list, or when the list is empty.</summary>
    public static IReadOnlyList<TodoThing> Of(CheckRecord check, DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(check);
        ArgumentNullException.ThrowIfNull(scan);
        var (id, os, hardware, security, network, software, diagnostics) = (check.Id, scan.OsInfo, scan.HardwareInfo, scan.SecurityPosture, scan.Network, scan.SoftwareInventory, scan.Diagnostics);
        return id switch
        {
            "os.restart" => [.. os.PendingRebootReasons.Concat(os.LeftoverFileOperations).Select(r => new TodoThing(r))],
            "hardware.memory" => [.. hardware.RamModules.Select(m => new TodoThing(m.Slot, m.CapacityGb is { } gb ? $"{gb:0.#} GB" : string.Empty))],
            "hardware.graphics" => [.. hardware.Gpus.Select(g => new TodoThing(g.Name, g.DriverVersion))],
            "hardware.network" => [.. hardware.NetworkAdapters.Select(a => new TodoThing(a.Name, a.Status))],
            "hardware.drives" => [.. hardware.Disks.Select(d => new TodoThing(d.Name, SizeText.OfMb(d.TotalSizeGb * 1024)))],
            "hardware.drive-health" => [.. hardware.Disks.Where(d => d.IsPhysicalDisk).Select(d => new TodoThing(d.Name, d.HealthStatusText))],
            "hardware.temperature" => [.. hardware.ThermalReadings.Select(t => new TodoThing(t.Sensor, $"{t.Celsius:0} °C"))],
            "hardware.crashes" => [.. hardware.RecentCrashes.Select(Of)],
            "hardware.shutdowns" => [.. hardware.UnexpectedShutdownEvents.Select(e => new TodoThing(When(e.TimestampUtc)))],
            "hardware.drivers" => [.. hardware.Drivers.Select(d => new TodoThing(d.DeviceName, d.Version))],
            "security.attack-rules" => [.. security.AsrRules.Select(r => new TodoThing(r.RuleName, r.Mode))],
            "security.startup" => [.. security.StartupEntries.Select(s => new TodoThing(StartNames.Of(s.Name), s.Publisher ?? string.Empty))],
            "security.extensions" => [.. security.BrowserExtensions.Select(e => new TodoThing(e.Name, e.Browser))],
            "security.services" => [.. security.ThirdPartyServices.Select(s => new TodoThing(StartNames.Of(s.DisplayName), s.Publisher ?? string.Empty))],
            "security.tasks" => [.. security.ScheduledTasks.Select(t => new TodoThing(StartNames.Of(t.TaskName), t.Publisher ?? string.Empty))],
            "security.listeners" => [.. security.NetworkListeners.Select(l => new TodoThing(l.ProcessName, $"{l.Protocol}, port {l.Port}"))],
            "security.hosts" => [.. security.CustomHostsEntries.Select(e => new TodoThing(e))],
            "security.driver-files" => [.. security.KernelDrivers.Select(d => new TodoThing(FileOf(d.Path), d.IsRunning ? "Running" : string.Empty)).OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)],
            "network.saved-wifi" => [.. network.SavedWifis.Select(w => new TodoThing(w.NetworkName))],
            "network.lookups" => [.. network.Lookups?.Servers.Select(s => new TodoThing(s.Owner.Length > 0 ? s.Owner : s.ServerAddress)) ?? []],
            "network.doors" => [.. network.Doors.Select(d => new TodoThing(d.Name, d.Openings.Count == 1 ? d.Openings[0] : Words.Count(d.Openings.Count, "opening")))],
            "network.guard" => [.. network.Guard.CutOff.Select(p => new TodoThing(p.Name))],
            "network.router" => [.. network.Router?.Doors.Select(d => new TodoThing(d.DoorName, $"{d.Protocol}, port {d.Port}")) ?? []],
            "network.devices" => [.. network.Devices.Select(d => new TodoThing(d.DeviceName.Length > 0 ? d.DeviceName : d.IpAddress, d.Maker))],
            "software.windows-list" => AppsFrom("WindowsRegistry"),
            "software.python" => AppsFrom("Python"),
            "software.applications-folder" => AppsFrom("Applications"),
            "software.wsl" => [.. software.WslDistros.Select(d => new TodoThing(d.Name, d.State))],
            "software.ai-tools" => [.. software.AiWorkspace.DetectedTools.Select(t => new TodoThing(t.Name, t.Version)), .. software.AiWorkspace.McpServers.Select(s => new TodoThing(s.Name, s.SourceConfig))],
            "software.duplicates" => [.. software.Overlaps.Select(o => new TodoThing(o.DisplayName, Words.Count(o.Installations.Count, "copy", "copies")))],
            "updates.uncovered" => [.. scan.Updates.Uncovered.Select(a => new TodoThing(a.Name, a.Version))],
            "updates.makers" => [.. scan.Updates.FromMakers.Select(m => new TodoThing(m.Name, $"{m.InstalledVersion} → {m.NewVersion}"))],
            "updates.crashes" => [.. scan.Updates.CrashingSinceUpdate.Select(c => new TodoThing(c.Name, Words.Count(c.Crashes, "crash", "crashes")))],
            "updates.summary" => [.. scan.Updates.PendingUpdates.Select(TodoThings.Of)],
            "environment.path" => [.. diagnostics.CommandShadows.Select(s => new TodoThing(s.Command, $"{s.ShadowedPaths.Count + 1} copies")), .. diagnostics.MissingPathDirectories.Select(d => new TodoThing(d, "Missing")), .. diagnostics.DuplicatePathEntries.Select(d => new TodoThing(d.Directory, $"{d.Count} times"))],
            "environment.running-tools" => [.. diagnostics.RunningLockProcesses.Select(p => new TodoThing(p.ProcessName))],
            "environment.variables" => [.. diagnostics.BrokenEnvVars.Select(e => new TodoThing(e.Name, e.Reason))],
            "environment.caches" => [.. diagnostics.CacheFootprints.Where(c => c.Exists).Select(c => new TodoThing(c.Category, c.SizeMb is { } mb ? SizeText.OfMb(mb) : string.Empty))],
            "recovery.restore-points" => [.. scan.RecoveryInfo.RestorePoints?.Select(p => new TodoThing(p.Description, p.CreationTimeUtc is { } made ? When(made) : string.Empty)) ?? []],
            "recovery.schedule" => [.. scan.RecoveryInfo.PlannedRuns?.Select(r => new TodoThing(r.Installs ? "Updates" : "Scan", r.Day is { } day ? $"{day}, {r.Time}" : $"Every day, {r.Time}")) ?? []],
            "security.holes.apps" or "security.support" or "security.holes.windows" or "security.holes.drivers" or "security.holes.packages" => [.. security.AdvisoryMatches.Where(m => ScanCheckCatalog.ForRule($"advisory.{m.AdvisoryId}.{m.ProductName}")?.Id == id).Select(m => new TodoThing(m.ProductName, m.InstalledVersion))],
            _ when id.StartsWith(ScanCheckCatalog.SoftwarePrefix, StringComparison.Ordinal) => AppsFrom(id[ScanCheckCatalog.SoftwarePrefix.Length..]),
            _ when id.StartsWith(ScanCheckCatalog.UpdatePrefix, StringComparison.Ordinal) => [.. scan.Updates.PendingUpdates.Where(u => IsFrom(u.Source, id[ScanCheckCatalog.UpdatePrefix.Length..])).Select(TodoThings.Of)],
            _ => []
        };

        IReadOnlyList<TodoThing> AppsFrom(string source) => [.. software.Applications.Where(a => IsFrom(a.Source, source)).Select(a => new TodoThing(a.FriendlyName ?? a.Name, a.Version))];
    }

    private static bool IsFrom(string source, string wanted) => source.Equals(wanted, StringComparison.OrdinalIgnoreCase);

    private static TodoThing Of(ReliabilityEvent crash) => new(crash.ProductName, When(crash.TimestampUtc));

    // The scan can come from Windows while this runs elsewhere, so both signs count
    private static string FileOf(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    private static string When(DateTimeOffset time) => time.ToLocalTime().ToString("MMM d, h:mm tt", CultureInfo.InvariantCulture);
}
