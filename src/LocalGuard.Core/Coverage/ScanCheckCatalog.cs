using LocalGuard.Core.Guide;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Coverage;

/// <summary>
/// The complete list of checks a scan makes. A check that is on this list and does not report back shows up as a fault,
/// so nothing can be left out without anyone noticing.
/// </summary>
public static class ScanCheckCatalog
{
    public const string AdminHint = $"Click {ButtonNames.ProbeFirmware} under {ScreenNames.ThisPc} → {TabNames.Drives} and allow it.";
    /// <summary>Follows the name of a package manager. All its checks are left out for this one reason.</summary>
    public const string IsNotInstalled = " is not installed on this PC.";
    public const string SoftwarePrefix = "software.manager.";
    public const string UpdatePrefix = "updates.manager.";

    private const string Pc = "This PC";
    private const string Hardware = "Drives and parts";
    private const string SecurityArea = "Security";
    private const string NetworkArea = "Network";
    private const string Software = "Apps";
    private const string Updates = "Updates";
    private const string Environment = "Storage";
    private const string Recovery = "Restore points";

    /// <summary>True for an open check that an administrator check would answer.</summary>
    public static bool WaitsForPermission(CheckRecord check)
    {
        ArgumentNullException.ThrowIfNull(check);
        return check.IsGap && check.HowToFix == AdminHint;
    }

    /// <summary>What no scan covers. Shown in every report, so that silence is never read as safety.</summary>
    public static IReadOnlyList<string> NeverChecked { get; } =
    [
        "Files are not searched for malware. That is the job of your antivirus, whose state LocalGuard checks.",
        "Saved passwords, cookies and browsing history are not read. Browser extensions are listed with what they may do, but their code is not examined.",
        "Apps that run without being installed, for example from a USB stick or a downloads folder, are not listed.",
        "Other accounts on this PC are not checked, only the signed-in one and settings that apply to everyone.",
        "Other devices in your network are only listed, and only in a network you marked as yours. Whether they are safe is not checked.",
        "Open network ports are listed for TCP only, not for UDP.",
        "Vulnerabilities nobody has published yet cannot be found."
    ];

    /// <summary>Values that are worked out from other values, or describe the scan itself.</summary>
    public static IReadOnlyList<string> DerivedFacts { get; } =
    [
        "Id", "TimestampUtc", "MachineName", "UserName", "OsPlatform", "IsElevated", "DurationMs", "Coverage", "Findings", "OverallStatus",
        "AdapterDiagnostics", "TrendReport.*"
    ];

    private static readonly List<ScanCheck> Fixed =
    [
        new("os.identity", "Windows, macOS or Linux version", Pc)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Rules = ["os.lifecycle"],
            Facts = ["OsInfo.Platform", "OsInfo.Edition", "OsInfo.Version", "OsInfo.Build", "OsInfo.Architecture", "OsInfo.LifecycleStatus", "OsInfo.LifecycleNote"]
        },
        new("os.uptime", "Time since the last start", Pc) { IsJudged = true, Facts = ["OsInfo.Uptime"], Rules = ["decl.os.long-uptime"] },
        new("os.restart", "Waiting restart", Pc)
        {
            Platforms = CheckPlatforms.Windows | CheckPlatforms.Linux, IsJudged = true, Rules = ["os.pending-reboot", "os.leftover-files"],
            Facts = ["OsInfo.PendingReboot", "OsInfo.PendingRebootReasons", "OsInfo.LeftoverFileOperations"]
        },

        new("hardware.system", "PC maker and model", Hardware) { Platforms = CheckPlatforms.Windows | CheckPlatforms.MacOS, Facts = ["HardwareInfo.Manufacturer", "HardwareInfo.Model", "HardwareInfo.Motherboard"] },
        new("hardware.processor", "Processor", Hardware) { Platforms = CheckPlatforms.All, Facts = ["HardwareInfo.CpuName", "HardwareInfo.LogicalCores", "HardwareInfo.CpuUtilizationPercent"] },
        new("hardware.memory", "Memory", Hardware) { Platforms = CheckPlatforms.All, Facts = ["HardwareInfo.TotalMemoryGb", "HardwareInfo.AvailableMemoryGb", "HardwareInfo.MemoryUtilizationPercent", "HardwareInfo.RamModules"] },
        new("hardware.graphics", "Graphics cards", Hardware) { IsJudged = true, Facts = ["HardwareInfo.Gpus"], Rules = ["hardware.gpu"] },
        new("hardware.network", "Network adapters", Hardware) { Facts = ["HardwareInfo.NetworkAdapters"] },
        new("hardware.firmware", "BIOS", Hardware) { Facts = ["HardwareInfo.BiosVendor", "HardwareInfo.BiosVersion", "HardwareInfo.BiosReleaseDate"] },
        new("hardware.drives", "Drives and free space", Hardware) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["HardwareInfo.Disks"], Rules = ["hardware.disk.critical", "hardware.disk.low-space"] },
        new("hardware.drive-health", "Drive wear, temperature and errors", Hardware)
        {
            IsJudged = true, Facts = ["HardwareInfo.Disks", "HardwareInfo.DriveTrends", "HardwareInfo.PrivilegedProbeTimestampUtc"], Rules = ["hardware.disk.wear", "hardware.disk.trend"],
            HowToFix = AdminHint
        },
        new("hardware.battery", "Battery", Hardware) { IsJudged = true, Facts = ["HardwareInfo.Battery"], Rules = ["hardware.battery"] },
        new("hardware.temperature", "Temperature sensors", Hardware) { Facts = ["HardwareInfo.ThermalReadings"] },
        new("hardware.crashes", "Program crashes in the last 7 days", Hardware) { IsJudged = true, Facts = ["HardwareInfo.RecentCrashes"], Rules = ["hardware.reliability.crashes"] },
        new("hardware.shutdowns", "Unexpected shutdowns in the last 30 days", Hardware)
        {
            IsJudged = true, Facts = ["HardwareInfo.UnexpectedShutdowns30d", "HardwareInfo.UnexpectedShutdownEvents"], Rules = ["hardware.reliability.unexpected-shutdowns"]
        },
        new("hardware.drivers", "Device drivers", Hardware) { IsJudged = true, Facts = ["HardwareInfo.Drivers"], Rules = ["hardware.drivers", "decl.drivers"] },

        Result("security.antivirus", "Antivirus", "defender.realtime", "defender.definitions", "av.registered", "av.unknown"),
        Result("security.antivirus-hardening", "Antivirus self-protection and unwanted apps", "defender.hardening", "defender.pua", "defender.tamper"),
        Result("security.antivirus-exceptions", "Places the antivirus skips", "defender.exclusions") with { HowToFix = AdminHint },
        Result("security.firewall", "Firewall", "firewall") with { Platforms = CheckPlatforms.All },
        Result("security.uac", "Administrator prompts", "uac"),
        Result("security.smartscreen", "Warnings about unknown downloads", "smartscreen"),
        Result("security.secureboot", "Secure Boot", "secureboot"),
        Result("security.tpm", "Security chip (TPM)", "tpm") with { HowToFix = AdminHint },
        Result("security.encryption", "Drive encryption", "bitlocker", "filevault", "disk-encryption") with { Platforms = CheckPlatforms.All, HowToFix = AdminHint },
        Result("security.memory-integrity", "Memory integrity", "hvci"),
        Result("security.lsa", "Sign-in secrets protection", "lsa.protection"),
        Result("security.smbv1", "Old file sharing (SMBv1)", "network.smbv1"),
        Result("security.windows-update", "Windows Update service", "windowsupdate.health"),
        Result("security.remote-desktop", "Remote Desktop", "rdp"),
        Result("security.exploit-protection", "Exploit protection", "exploit.protection") with { Facts = ["SecurityPosture.Checks", "SecurityPosture.ExploitProtectionEnabled", "SecurityPosture.ExploitProtectionSummary"] },
        Result("security.accounts", "Built-in accounts", "accounts.builtin"),
        Result("security.automatic-sign-in", "Automatic sign-in", "signin.automatic"),
        Result("security.sip", "System Integrity Protection", "sip") with { Platforms = CheckPlatforms.MacOS },
        Result("security.gatekeeper", "Gatekeeper", "gatekeeper") with { Platforms = CheckPlatforms.MacOS },
        new("security.attack-rules", "Attack surface reduction rules", SecurityArea) { Facts = ["SecurityPosture.AsrRules"] },
        new("security.startup", "Programs that start with Windows", SecurityArea) { IsJudged = true, Facts = ["SecurityPosture.StartupEntries"], Rules = ["security.startup"] },
        new("security.extensions", "Browser extensions", SecurityArea)
        {
            IsJudged = true, Facts = ["SecurityPosture.BrowserExtensions"], Rules = ["security.extensions"],
            Limit = "Chrome, Edge, Brave, Opera, Vivaldi, Chromium, Yandex, Comet and Firefox in their normal folders. Extra permissions given to a Firefox add-on later are not shown."
        },
        new("security.services", "Services from other companies", SecurityArea) { IsJudged = true, Facts = ["SecurityPosture.ThirdPartyServices"], Rules = ["security.services"] },
        new("security.tasks", "Scheduled tasks", SecurityArea) { Facts = ["SecurityPosture.ScheduledTasks"], Limit = @"Tasks in Windows' own folder (\Microsoft\Windows) are listed only when their program is not from Microsoft." },
        new("security.listeners", "Programs waiting for network connections", SecurityArea)
        {
            IsJudged = true, Facts = ["SecurityPosture.NetworkListeners"], Rules = ["security.network.exposed", "decl.security.exposed"], Limit = "TCP only."
        },
        new("security.hosts", "Hosts file", SecurityArea)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["SecurityPosture.CustomHostsEntriesCount", "SecurityPosture.CustomHostsEntries"], Rules = ["security.hosts"]
        },
        new("security.driver-files", "Driver files", SecurityArea) { Facts = ["SecurityPosture.KernelDrivers"] },
        new("security.holes.apps", "Known vulnerabilities in apps", SecurityArea)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["SecurityPosture.AdvisoryMatches", "SecurityPosture.HoleCoverage", "SecurityPosture.ClosedHoles"], Rules = ["advisory."],
            HowToFix = "Run an online scan, which downloads the security list."
        },
        new("security.support", "Apps that no longer get security fixes", SecurityArea)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["SecurityPosture.AdvisoryMatches"], Rules = ["advisory.NO-MORE-FIXES"], HowToFix = "Run an online scan, which downloads the security list."
        },
        new("security.holes.windows", "Missing Windows security updates", SecurityArea)
        {
            IsJudged = true, Facts = ["SecurityPosture.AdvisoryMatches", "SecurityPosture.HoleCoverage", "SecurityPosture.ClosedHoles"], Rules = ["advisory.windows"], HowToFix = "Run an online scan, which downloads the security list."
        },
        new("security.holes.drivers", "Drivers known to be abused", SecurityArea)
        {
            IsJudged = true, Facts = ["SecurityPosture.AdvisoryMatches", "SecurityPosture.HoleCoverage"], Rules = ["advisory.ABUSED-DRIVER"], HowToFix = "Run an online scan, which downloads the security list."
        },

        new("security.holes.packages", "Known vulnerabilities in developer packages", SecurityArea)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["SecurityPosture.AdvisoryMatches"], Rules = ["advisory.osv"], HowToFix = "Open Security, then Known vulnerabilities, and click Check Online beside Developer packages."
        },

        new("network.connection", "The network this PC is in", NetworkArea) { Facts = ["Network.Current"] },
        new("network.wifi", "Lock of this Wi-Fi", NetworkArea) { IsJudged = true, Facts = ["Network.Wifi"], Rules = ["network.wifi"], Limit = "A fake Wi-Fi that copies the name, the password and the lock cannot be told apart." },
        new("network.saved-wifi", "Saved Wi-Fis", NetworkArea) { IsJudged = true, Facts = ["Network.SavedWifis"], Rules = ["network.saved-wifi"] },
        new("network.lookups", "Who finds websites for this PC", NetworkArea) { IsJudged = true, Facts = ["Network.Lookups"], Rules = ["network.lookups"], Limit = "Some browsers use their own servers. Those are not shown." },
        new("network.proxy", "Detours of web traffic (proxy)", NetworkArea) { IsJudged = true, Facts = ["Network.Proxy"], Rules = ["network.proxy"] },
        new("network.doors", "Firewall permissions", NetworkArea) { IsJudged = true, Facts = ["Network.Doors"], Rules = ["network.doors"] },
        new("network.guard", "What LocalGuard blocks", NetworkArea) { IsJudged = true, Facts = ["Network.Guard"], Rules = ["network.guard"] },
        new("network.router", "What the router lets in", NetworkArea) { IsJudged = true, Facts = ["Network.Router"], Rules = ["network.router"], Limit = "Only what devices opened by themselves (UPnP). The router does not show what was opened by hand." },
        new("network.devices", "Devices in your network", NetworkArea) { IsJudged = true, Facts = ["Network.Devices"], Rules = ["network.devices"], Limit = "Devices that sleep or do not answer are missing." },

        new("software.windows-list", "Apps in the Windows list", Software) { Facts = ["SoftwareInventory.Applications"], Limit = "Entries that an installer marked as hidden parts of another app are counted but not listed." },
        new("software.python", "Python versions", Software) { Facts = ["SoftwareInventory.Applications"] },
        new("software.applications-folder", "Applications folder", Software) { Platforms = CheckPlatforms.MacOS, Facts = ["SoftwareInventory.Applications"] },
        new("software.wsl", "Linux inside Windows (WSL)", Software) { Facts = ["SoftwareInventory.WslDistros"] },
        new("software.ai-tools", "AI tools and their settings", Software) { Platforms = CheckPlatforms.All, Facts = ["SoftwareInventory.AiWorkspace"] },
        new("software.duplicates", "Apps installed twice", Software) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["SoftwareInventory.Overlaps"], Rules = ["software.overlap"] },

        new("updates.uncovered", "Apps LocalGuard cannot update", Updates)
        {
            Facts = ["Updates.Uncovered"], HowToFix = "Run an online scan again.",
            Limit = "Only desktop apps are listed. LocalGuard cannot see whether an app updates itself."
        },
        new("updates.makers", "Newer versions at the makers", Updates)
        {
            Platforms = CheckPlatforms.All, Facts = ["Updates.FromMakers"], HowToFix = "Run an online scan, which downloads the security list."
        },
        new("updates.crashes", "Apps that crash since their update", Updates)
        {
            IsJudged = true, Facts = ["Updates.CrashingSinceUpdate"], Rules = ["reliability.after-update"],
            Limit = "Only updates that LocalGuard installed in the last 14 days, of apps whose folder is known."
        },
        new("updates.summary", "Waiting updates", Updates) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["Updates.*"], Rules = ["updates.", "decl.updates"] },

        new("environment.path", "Command search path", Environment)
        {
            Platforms = CheckPlatforms.All, IsJudged = true, Rules = ["diagnostics.path"],
            Facts = ["Diagnostics.DuplicatePathEntries", "Diagnostics.MissingPathDirectories", "Diagnostics.CommandShadows"]
        },
        new("environment.running-tools", "Running tools that can block updates", Environment) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["Diagnostics.RunningLockProcesses"], Rules = ["diagnostics.process"] },
        new("environment.variables", "Settings that block the network", Environment) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["Diagnostics.BrokenEnvVars"], Rules = ["diagnostics.env"] },
        new("environment.caches", "Temporary files and caches", Environment) { Platforms = CheckPlatforms.All, IsJudged = true, Facts = ["Diagnostics.CacheFootprints"], Rules = ["maintenance.cache"] },
        new("environment.recycle-bin", "Recycle Bin", Environment) { Facts = ["Diagnostics.RecycleBin"] },
        new("environment.previous-windows", "Files of a previous Windows", Environment) { Facts = ["Diagnostics.PreviousWindowsUtc"] },

        new("recovery.restore-points", "Restore points", Recovery)
        {
            IsJudged = true, Rules = ["recovery.restore", "decl.recovery"],
            Facts = ["RecoveryInfo.SystemRestoreEnabled", "RecoveryInfo.SystemRestoreSummary", "RecoveryInfo.RestorePoints"], HowToFix = AdminHint
        },
        new("recovery.schedule", "Automatic scans and updates", Recovery) { Platforms = CheckPlatforms.Windows, Facts = ["RecoveryInfo.PlannedRuns"] },

        .. ProtectionCatalog.All.Select(p => new ScanCheck($"security.protection.{p.Id}", p.Title, SecurityArea)
        {
            IsJudged = !p.IsExtra,
            Facts = [p.IsExtra ? "SecurityPosture.ExtraProtections" : "SecurityPosture.Checks"],
            Results = p.IsExtra ? [] : [$"protection.{p.Id}"],
            Rules = p.IsExtra ? [] : [$"security.protection.{p.Id}"]
        })
    ];

    private static readonly Dictionary<string, ScanCheck> ById = Fixed.ToDictionary(c => c.Id, StringComparer.Ordinal);

    public static IReadOnlyList<ScanCheck> All => Fixed;

    public static IEnumerable<ScanCheck> For(CheckPlatforms platform) => Fixed.Where(c => c.Platforms.HasFlag(platform));

    public static ScanCheck Installed(string managerId, string name) =>
        new($"{SoftwarePrefix}{managerId}", $"Apps from {name}", Software) { Platforms = CheckPlatforms.All, Facts = ["SoftwareInventory.Applications", "SoftwareInventory.DetectedManagers"] };

    public static ScanCheck Outdated(string managerId, string name) =>
        new($"{UpdatePrefix}{managerId}", $"Updates from {name}", Updates) { Platforms = CheckPlatforms.All, Facts = ["Updates.*"], HowToFix = "Run an online scan again. If it keeps failing, open the log for the exact error." };

    public static ScanCheck? Find(string id) => id switch
    {
        _ when id.StartsWith(SoftwarePrefix, StringComparison.Ordinal) => Installed(id[SoftwarePrefix.Length..], id[SoftwarePrefix.Length..]),
        _ when id.StartsWith(UpdatePrefix, StringComparison.Ordinal) => Outdated(id[UpdatePrefix.Length..], id[UpdatePrefix.Length..]),
        _ => ById.GetValueOrDefault(id)
    };

    public static bool Covers(string checkId, string fact) => Find(checkId)?.Facts.Any(f => Matches(f, fact)) == true;

    /// <summary>The check a finding comes from, or null for an unknown rule.</summary>
    public static ScanCheck? ForRule(string ruleId) => Fixed
        .SelectMany(c => c.Rules, (check, rule) => (check, rule))
        .Where(x => ruleId.StartsWith(x.rule, StringComparison.OrdinalIgnoreCase))
        .OrderByDescending(x => x.rule.Length)
        .Select(x => x.check)
        .FirstOrDefault();

    public static ScanCheck? ForResult(string resultId) => Fixed.Find(c => c.Results.Contains(resultId, StringComparer.Ordinal));

    /// <summary>True when <paramref name="pattern"/> names this value or something it is part of.</summary>
    public static bool Matches(string pattern, string fact) => pattern.EndsWith(".*", StringComparison.Ordinal)
        ? fact.StartsWith(pattern[..^1], StringComparison.Ordinal) || fact == pattern[..^2]
        : fact == pattern || fact.StartsWith(pattern + ".", StringComparison.Ordinal);

    private static ScanCheck Result(string id, string title, params string[] results) => new(id, title, SecurityArea)
    {
        IsJudged = true, Facts = ["SecurityPosture.Checks"], Results = results, Rules = [.. results.Select(r => $"security.{r}")]
    };
}
