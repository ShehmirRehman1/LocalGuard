using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

public sealed record LocalGuardActionDescriptor(
    string ActionId,
    string Screen,
    string ButtonLabel,
    string PlainPurpose,
    string SafetyLevel,
    bool RequiresAdmin,
    bool Reversible);

public static class LocalGuardActionCatalog
{
    private static readonly IReadOnlyList<LocalGuardActionDescriptor> Catalog =
    [
        new(
            "CreateRestorePoint",
            "Recovery → Restore & Schedule",
            "Create Restore Point",
            "Creates a Windows System Restore snapshot so you can undo system changes if needed.",
            "Safe Safeguard",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "ApplyBalancedUpdates",
            "Updates → Pending",
            "Update All",
            "Installs approved pending updates using your active safety policy while pausing locked apps.",
            "Routine",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "RunSafePipeline",
            "Updates → Pipeline",
            "Run Pipeline",
            "Runs LocalGuard's 7-stage update flow: discover, resolve overlaps, create restore point, upgrade, verify, and audit.",
            "Safe Orchestrated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "RunDryRunPipeline",
            "Updates → Pipeline",
            "Dry-Run",
            "Simulates the update plan read-only and previews what will update, pause, or skip.",
            "ReadOnly",
            RequiresAdmin: false,
            Reversible: true),
        new(
            "WindowsUpdateInstall",
            "Updates → Pending → ⋯ menu",
            "Install Windows Updates",
            "Installs pending Windows OS quality and security patches via Windows Update Agent.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "WindowsDriverInstall",
            "Updates → Pending",
            "Install Driver",
            "Installs one driver that Windows Update offers for this PC. Only drivers the user ticks are installed.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "WslUpdate",
            "Updates → Pending → ⋯ menu",
            "Update WSL Kernel",
            "Updates the Windows Subsystem for Linux kernel to the latest Microsoft release.",
            "Routine",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DefenderUpdateSignatures",
            "Security → Posture",
            "Update Defender",
            "Downloads the latest Microsoft Defender virus and threat definitions.",
            "Routine",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DefenderQuickScan",
            "Security → Posture",
            "Quick Scan",
            "Runs a fast Microsoft Defender malware check across critical Windows folders.",
            "ReadOnly",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "EnableDefenderPuaProtection",
            "Security → Posture (select check)",
            "Run Remediation Action",
            "Enables Potentially Unwanted Application blocking in Microsoft Defender.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "EnableFirewallAllProfiles",
            "Security → Posture (select check)",
            "Run Remediation Action",
            "Turns on Windows Firewall across Domain, Private, and Public network profiles.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "EnableLsaRunAsPpl",
            "Security → Posture (select check)",
            "Run Remediation Action",
            "Enables Local Security Authority (LSA) protection to defend Windows login credentials.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "ProtectionTurnOn",
            "Security → Posture or Exploit Protection",
            "Turn On",
            "Switches on one Windows protection from a fixed list and remembers the old value.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "ProtectionUndo",
            "Security → Posture or Exploit Protection",
            "Undo",
            "Puts one Windows protection back to the value it had before LocalGuard changed it.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "SetAsideProgramFolder",
            "Applications → Leftovers",
            "Move Aside",
            "Moves the folder of an uninstalled program out of Program Files. It can be put back.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "PutBackProgramFolder",
            "Applications → Leftovers",
            "Put Back",
            "Moves a folder that LocalGuard set aside back to where it was.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DeleteSetAsideFolder",
            "Applications → Leftovers",
            "Delete for Good",
            "Deletes a folder that LocalGuard set aside. This cannot be undone.",
            "Destructive",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "TurnOffFirewallRule",
            "Applications → Leftovers",
            "Move Aside",
            "Turns off a firewall rule that still lets an uninstalled program through. It can be turned on again.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "TurnOnFirewallRule",
            "Applications → Leftovers",
            "Put Back",
            "Turns on a firewall rule again that LocalGuard turned off.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DeleteFirewallRule",
            "Applications → Leftovers",
            "Delete for Good",
            "Deletes a firewall rule that LocalGuard turned off. This cannot be undone.",
            "Destructive",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "DisableSmbV1",
            "Security → Posture (select check)",
            "Run Remediation Action",
            "Disables the legacy SMBv1 file-sharing protocol known for ransomware exploits.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "EnableCoreDefenderAsrAudit",
            "Security → ASR & Mitigations",
            "Enable Core ASR (Audit)",
            "Turns on 8 Attack Surface Reduction rules that only record risky behavior. Rules that already block stay as they are.",
            "Safe Audit",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "CleanSafeCaches",
            "Cleanup & Repair → Cache Cleanup",
            "Clean Safe Caches",
            "Safely removes temporary files and package download caches without touching personal documents or apps.",
            "Safe Cleanup",
            RequiresAdmin: false,
            Reversible: false),
        new(
            "CleanUserPath",
            "Cleanup & Repair → PATH & Environment",
            "Clean PATH",
            "Backs up and removes duplicate or missing folders from your user PATH environment variable.",
            "Safe Reversible",
            RequiresAdmin: false,
            Reversible: true),
        new(
            "SfcVerifyOnly",
            "Cleanup & Repair → System Repair",
            "Verify Files",
            "Checks Windows protected system files read-only without modifying anything.",
            "ReadOnly",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "SfcScanNow",
            "Cleanup & Repair → System Repair",
            "Run Repair",
            "Scans and repairs corrupted Windows protected system files (SFC /scannow).",
            "Elevated Repair",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "DismCheckHealth",
            "Cleanup & Repair → System Repair",
            "Check Health",
            "Quickly inspects Windows Component Store health flags read-only.",
            "ReadOnly",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DismScanHealth",
            "Cleanup & Repair → System Repair",
            "Scan Health",
            "Runs a thorough read-only Windows Component Store integrity scan.",
            "ReadOnly",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "DismRestoreHealth",
            "Cleanup & Repair → System Repair",
            "Restore Image",
            "Repairs Windows system image files using clean Windows Update sources.",
            "Elevated Repair",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "DismStartComponentCleanup",
            "Cleanup & Repair → System Repair",
            "Clean Store",
            "Purges superseded old Windows update component binaries (DISM StartComponentCleanup).",
            "Elevated Cleanup",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "CleanupWindowsTempAndDeliveryOpt",
            "Cleanup & Repair → System Repair",
            "Clean Temp",
            "Deletes old Windows temporary files, old crash and error reports, and downloads that Windows shares with other PCs.",
            "Elevated Cleanup",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "RemovePreviousWindows",
            "Cleanup & Repair → System Repair",
            "Remove Old Windows",
            "Deletes the previous Windows that was kept in C:\\Windows.old after a big update. Windows' own Disk Cleanup does the work.",
            "Elevated Cleanup",
            RequiresAdmin: true,
            Reversible: false),
        new(
            "OptimizeSystemDrive",
            "Cleanup & Repair → System Repair",
            "Optimize Drive",
            "Runs native SSD TRIM / storage optimization on the Windows system drive.",
            "Elevated",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "CollectPrivilegedHardwareProbe",
            "Hardware → Storage & System",
            "Probe SMART",
            "Collects elevated NVMe wear, temperature, TPM, and firmware sensor counters.",
            "ReadOnly",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "ExportDriversBackup",
            "Hardware → Storage & System",
            "Backup Drivers",
            "Exports all third-party Windows device drivers into a local recovery folder.",
            "Safe Safeguard",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "ScheduleScanTask",
            "Recovery → Restore & Schedule",
            "Schedule Scan",
            "Configures recurring automatic device health and update scans.",
            "Routine",
            RequiresAdmin: true,
            Reversible: true),
        new(
            "PinOrResolveOverlap",
            "Applications → Overlaps & Pinned",
            "Pin / Uninstall via ⋯",
            "Consolidates duplicate installations tracked by multiple package managers or pins a version.",
            "Review",
            RequiresAdmin: false,
            Reversible: true)
    ];

    private static readonly Dictionary<string, LocalGuardActionDescriptor> ById =
        Catalog.ToDictionary(d => d.ActionId, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<LocalGuardActionDescriptor> AllActions => Catalog;

    public static LocalGuardActionDescriptor? ResolveForBrokerAction(BrokerActionId? actionId)
    {
        if (actionId is null) return null;
        return ById.TryGetValue(actionId.Value.ToString(), out var descriptor) ? descriptor : null;
    }

    public static LocalGuardActionDescriptor ResolveForFinding(DiagnosticFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        if (ResolveForBrokerAction(finding.SuggestedBrokerAction) is { } direct)
        {
            return direct;
        }

        if (finding.RuleId.Contains("overlap", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("Multiple managers", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("duplicate install", StringComparison.OrdinalIgnoreCase))
        {
            return ById["PinOrResolveOverlap"];
        }

        if (finding.RuleId.Contains("path", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("PATH", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("shadowed", StringComparison.OrdinalIgnoreCase))
        {
            return ById["CleanUserPath"];
        }

        if (finding.RuleId.Contains("cache", StringComparison.OrdinalIgnoreCase) ||
            finding.Category.Contains("Cache", StringComparison.OrdinalIgnoreCase))
        {
            return ById["CleanSafeCaches"];
        }

        if (finding.RuleId.Contains("reboot", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("Restart", StringComparison.OrdinalIgnoreCase) ||
            finding.Title.Contains("Reboot", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalGuardActionDescriptor(
                "RestartWindows",
                "Windows Start Menu",
                "Restart PC",
                "Finish installing pending Windows updates and clear system restart locks before major runtime upgrades.",
                "Routine",
                RequiresAdmin: false,
                Reversible: true);
        }

        if (finding.Category.Contains("Security", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalGuardActionDescriptor(
                "ReviewSecurityPosture",
                "Security → Posture",
                "Review Control Details",
                "Open the Security tab to inspect this control and apply any supported guided fix.",
                "Review",
                RequiresAdmin: false,
                Reversible: true);
        }

        if (finding.Category.Contains("Updates", StringComparison.OrdinalIgnoreCase))
        {
            return ById["ApplyBalancedUpdates"];
        }

        return new LocalGuardActionDescriptor(
            "InspectHomeAttention",
            "Home → Attention",
            "Inspect Recommendation",
            "Select this item on the Home Attention list to inspect technical evidence and guidance.",
            "Review",
            RequiresAdmin: false,
            Reversible: true);
    }

    public static LocalGuardActionDescriptor? ResolveForSecurityCheck(SecurityCheckResult check)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (ResolveForBrokerAction(check.SuggestedBrokerAction) is { } direct)
        {
            return direct;
        }

        if (check.Id.Contains("bitlocker", StringComparison.OrdinalIgnoreCase))
        {
            return new LocalGuardActionDescriptor(
                "ReviewBitLocker",
                "Windows Settings → Privacy & security → Device encryption",
                "Turn On Device Encryption",
                "Protects files if the laptop or drive is lost or stolen (back up your Microsoft recovery key first).",
                "Elevated",
                RequiresAdmin: true,
                Reversible: true);
        }

        if (check.Id.Contains("tpm", StringComparison.OrdinalIgnoreCase))
        {
            return ById["CollectPrivilegedHardwareProbe"];
        }

        return null;
    }
}
