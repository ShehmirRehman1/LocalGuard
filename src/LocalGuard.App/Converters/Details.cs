using System.Globalization;
using Avalonia.Data.Converters;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.Converters;

/// <summary>The small lines of detail under an entry, worded the same on every page. What could not be read is said, never shown as zero.</summary>
public static class Details
{
    public static readonly IValueConverter Drive = Line<DiskHealthInfo>(DriveLine);
    public static readonly IValueConverter DriveHistory = Line<DriveHealthTrend>(t => $"{t.ReadingCount} day(s) recorded since {t.SinceUtc.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.CurrentCulture)}");
    public static readonly IValueConverter NetworkAdapter = Line<NetworkAdapterInfo>(a => Join(a.Type, a.MacAddress));
    public static readonly IValueConverter Crash = Line<ReliabilityEvent>(e => Join(When(e.TimestampUtc), e.Source));
    public static readonly IValueConverter Startup = Line<StartupEntry>(s => Join(s.Location, s.ResolvedTargetPath is { Length: > 0 } file && !s.Command.Contains(file, StringComparison.OrdinalIgnoreCase) ? $"starts {file}" : null));
    public static readonly IValueConverter LastChanged = Line<SpaceItem>(i => $"changed {i.LastChangedUtc.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.CurrentCulture)}");
    public static readonly IValueConverter Extension = Line<BrowserExtension>(e => Join(e.Browser, e.Profile, e.Version.Length > 0 ? $"version {e.Version}" : null, e.DescribeOrigin(), e.DescribeState()));
    public static readonly IValueConverter ExtensionAbilities = Line<BrowserExtension>(e => e.Abilities.Count == 0 ? "No far-reaching permission" : $"May {string.Join(", ", e.Abilities)}");
    public static readonly IValueConverter Service = Line<ServiceSecurityEntry>(s => Join(s.ServiceName, s.StartType));
    public static readonly IValueConverter Listener = Line<NetworkListenerEntry>(l => Join($"{l.Protocol} {l.LocalAddress}", $"process {l.ProcessId}"));
    public static readonly IValueConverter ScheduledTask = Line<ScheduledTaskEntry>(TaskLine);
    public static readonly IValueConverter DriverFile = Line<KernelDriverFile>(d => Join(d.IsRunning ? "Running" : "Not running", d.ShortHash.Length > 0 ? $"fingerprint {d.ShortHash}" : "fingerprint could not be read"));
    public static readonly IValueConverter Hole = Line<VulnerabilityAdvisoryMatch>(m => Join(m.FixedInVersion is { } version ? $"Fixed in version {version}" : null, m.FoundUtc is { } found ? $"on this PC since {Day(found)}" : null, m.PackageId, m.Source));
    public static readonly IValueConverter HoleCount = Line<VulnerabilityAdvisoryMatch>(m => m.ExploitedCveIds.Count == 0 ? $"Show all {m.CveIds.Count} hole numbers" : $"Show all {m.CveIds.Count} hole numbers, {m.ExploitedCveIds.Count} used in attacks");
    public static readonly IValueConverter HoleNumbers = Line<VulnerabilityAdvisoryMatch>(HoleLines);
    public static readonly IValueConverter ClosedHoles = Line<ClosedHoleGroup>(h => $"{h.CveIds.Count} security hole{(h.CveIds.Count == 1 ? string.Empty : "s")} {(h.Outcome == HoleOutcome.ListCorrected ? "taken back" : "closed")}{(h.ExploitedCveIds.Count == 0 ? string.Empty : $", {h.ExploitedCveIds.Count} used in attacks")}");
    public static readonly IValueConverter ClosedHoleReason = Line<ClosedHoleGroup>(h => Join(h.DescribeReason(), $"first seen {Day(h.FoundUtc)}", $"gone {Day(h.ClosedUtc)}"));
    public static readonly IValueConverter ClosedHoleNumbers = Line<ClosedHoleGroup>(h => string.Join(", ", h.CveIds));
    public static readonly IValueConverter Released = Line<PendingUpdateItem>(u => $"{(u.ReleasedUtc is { } day ? day.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.CurrentCulture) : "Date not given by its source")}{(u.IsPreRelease ? " · test version" : string.Empty)}");
    public static readonly IValueConverter NewerByFreshInstall = Line<PendingUpdateItem>(u => u.HasNewerByFreshInstall ? $"Version {u.FreshInstallVersion} exists too, but it cannot replace the installed one. To get it, uninstall the app first, then install it again." : string.Empty);
    public static readonly IValueConverter CrashingApp = Line<UpdateTrouble>(a => $"Crashed {a.Crashes} times since its update from {a.PreviousVersion} to {a.NewVersion} on {Day(a.UpdatedUtc)}, last {When(a.LastCrashUtc)}. Not once in the two weeks before.");
    public static readonly IValueConverter FromMaker = Line<MakerUpdate>(u => $"From {u.Server} · in the list since {u.FirstSeen.ToString("MMM d, yyyy", CultureInfo.CurrentCulture)}");
    public static readonly IValueConverter Uncovered = Line<UncoveredApp>(a => a.Explain());
    public static readonly IValueConverter Distro = Line<WslDistroInfo>(d => Join($"WSL v{d.Version}", d.IsDefault ? "Default" : null));
    public static readonly IValueConverter AiTool = Line<AiToolInfo>(t => Join(t.Command, t.ResolvedPath));
    public static readonly IValueConverter McpServer = Line<McpServerInfo>(s => Join($"{s.ArgCount} argument(s)", $"{s.EnvVarCount} setting(s) passed to it, never read"));

    /// <summary>
    /// The text of an empty list. "None found" is only said when the check behind it finished.
    /// The parameter is the scan value and the text, for example "HardwareInfo.Gpus|No graphics card found.".
    /// </summary>
    public static readonly IValueConverter Empty = new FuncValueConverter<ScanCoverage?, string?, string>((coverage, parameter) =>
    {
        var parts = parameter!.Split('|', 2);
        if (coverage is null or { Checks.Count: 0 }) return "Not checked yet.";
        return coverage.WhyUnknown(parts[0]) is { } why ? $"This could not be fully checked. {why}" : parts[1];
    });

    public static readonly IValueConverter IsKnown = new FuncValueConverter<ScanCoverage?, string?, bool>((coverage, fact) =>
        coverage is { Checks.Count: > 0 } && coverage.WhyUnknown(fact!) is null);

    public static string When(DateTimeOffset time) => (string)UtcToLocalDisplayConverter.Instance.Convert(time, typeof(string), null, CultureInfo.CurrentCulture);

    private static string Day(DateTimeOffset time) => time.ToLocalTime().ToString("MMM d, yyyy", CultureInfo.CurrentCulture);

    public static string WhenExactly(DateTimeOffset time) => time.ToLocalTime().ToString("MMM d, h:mm:ss tt", CultureInfo.CurrentCulture);

    public static string Took(long milliseconds) => milliseconds < 1000 ? "under 1 second" : $"{(milliseconds / 1000.0).ToString("0.#", CultureInfo.CurrentCulture)} seconds";

    public static string Abilities(AdapterCapabilities capabilities)
    {
        (AdapterCapabilities Ability, string Text)[] known =
        [
            (AdapterCapabilities.Discover, "list apps"), (AdapterCapabilities.CheckOutdated, "find updates"), (AdapterCapabilities.Upgrade, "update"),
            (AdapterCapabilities.Rollback, "go back a version"), (AdapterCapabilities.Uninstall, "uninstall")
        ];
        return $"Can {string.Join(", ", known.Where(k => capabilities.HasFlag(k.Ability)).Select(k => k.Text))}";
    }

    private static string DriveLine(DiskHealthInfo disk)
    {
        if (!disk.IsPhysicalDisk) return disk.FreeSpacePercent is { } free ? $"{free}% free" : string.Empty;
        if (disk.HealthReadUtc is not { } read) return "Wear and errors were not read. Probe Firmware & SMART may show them.";
        return Join(
            disk.HasDriveWarning ? "The drive itself reports a problem" : null,
            disk.SparePercent is { } spare ? $"{spare}% spare blocks left" : null,
            disk.ReadErrorsUncorrected is { } reads ? $"{reads} read errors" : "read errors not reported",
            disk.WriteErrorsUncorrected is { } writes ? $"{writes} write errors" : "write errors not reported",
            $"read {When(read)}");
    }

    private static string TaskLine(ScheduledTaskEntry task) => Join(
        task.NextRun is "" or "N/A" ? "No next run planned" : $"Next run {task.NextRun}",
        task.Author is "" or "N/A" ? "Author not given" : $"made by {task.Author}",
        task.Publisher is { Length: > 0 } publisher ? $"signed by {publisher}" : null,
        task.Path);

    private static string HoleLines(VulnerabilityAdvisoryMatch match)
    {
        var others = match.CveIds.Except(match.ExploitedCveIds, StringComparer.OrdinalIgnoreCase).ToList();
        string?[] lines =
        [
            match.ExploitedCveIds.Count > 0 ? $"Used in attacks: {string.Join(", ", match.ExploitedCveIds)}" : null,
            others.Count > 0 ? string.Join(", ", others) : null
        ];
        return string.Join(Environment.NewLine, lines.OfType<string>());
    }

    private static string Join(params string?[] parts) => string.Join(" · ", parts.Where(p => !string.IsNullOrWhiteSpace(p)));

    private static FuncValueConverter<T?, string> Line<T>(Func<T, string> write) where T : class => new(value => value is null ? string.Empty : write(value));
}
