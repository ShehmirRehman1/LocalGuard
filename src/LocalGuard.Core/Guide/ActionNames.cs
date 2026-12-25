using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

/// <summary>What the records of LocalGuard's own actions mean, in plain words. The app and the reports both use them.</summary>
public static class ActionNames
{
    private static readonly Dictionary<string, string> Words = new(StringComparer.Ordinal)
    {
        ["CopyAiBrief"] = "Copied a report",
        ["ExportHtmlReport"] = "Saved a web page report",
        ["ExportAiBriefJson"] = "Saved a short report for an AI",
        ["ExportFullReportJson"] = "Saved a full report for an AI",
        ["ExportPdfReport"] = "Saved a PDF report",
        ["ExportMarkdownSummary"] = "Saved a Markdown report",
        ["ExportPlainTextReport"] = "Saved a text report",
        ["ExportCsvInventory"] = "Saved a table of the apps",
        ["ExportSupportBundleZip"] = "Saved files for support",
        ["DeviceScanOffline"] = "Scanned the PC",
        ["DeviceScanOnline"] = "Scanned the PC and looked online",
        ["ChronologicalPipelineRun"] = "Ran a planned update",
        ["ChronologicalPipelineDryRun"] = "Tried out a planned update",
        ["ApplyUpdatePlan"] = "Installed updates",
        ["ScheduledUpdatePutOff"] = "Put off a planned update",
        ["ExecuteBatch"] = "Did several steps as administrator",
        ["UpdateFromMaker"] = "Updated with the maker's installer",
        ["InstallFromSetupList"] = "Installed from a list of apps",
        ["SaveManifestBaseline"] = "Saved a list of the apps",
        ["ImportManifestJson"] = "Opened a list of apps",
        ["DeleteManifestBaseline"] = "Deleted a list of apps",
        ["CleanSafeCaches"] = "Cleaned up",
        ["EmptyRecycleBin"] = "Emptied the Recycle Bin",
        ["CleanUserPath"] = "Cleaned PATH",
        ["RestoreUserPath"] = "Undid the cleaning of PATH",
        ["SetAsideLeftover"] = "Moved leftovers aside",
        ["DisableMcpServer"] = "Turned off a server for AI tools",
        ["EnableMcpServer"] = "Turned on a server for AI tools",
        ["ForgetWifi"] = "Made Windows forget a Wi-Fi",
        ["RestartPc"] = "Restarted the PC",
        ["RefreshSecurityList"] = "Updated the list of known holes",
        ["RefreshOsv"] = "Checked developer packages online",
        ["LocalNotification"] = "Sent a message",
        ["RecoverCorruptDatabase"] = "Started the records again after damage",
        ["CheckForAppUpdates"] = "Looked for a newer LocalGuard",
        ["LaunchVerifiedInstaller"] = "Started the update of LocalGuard",
        ["OwnUpdateFinished"] = "Updated LocalGuard",
        ["ActivateLicenseOffline"] = "Checked a license key",
        ["RemoveLicense"] = "Removed the license key",

        // By the administrator helper
        [nameof(BrokerActionId.DefenderUpdateSignatures)] = "Updated the virus list",
        [nameof(BrokerActionId.DefenderQuickScan)] = "Scanned for malware",
        [nameof(BrokerActionId.EnableDefenderPuaProtection)] = "Turned on blocking of unwanted apps",
        [nameof(BrokerActionId.DisableSmbV1)] = "Turned off old file sharing",
        [nameof(BrokerActionId.EnableFirewallAllProfiles)] = "Turned on Windows Firewall",
        [nameof(BrokerActionId.WindowsUpdateInstall)] = "Installed Windows updates",
        [nameof(BrokerActionId.DismCheckHealth)] = "Checked Windows parts quickly",
        [nameof(BrokerActionId.DismScanHealth)] = "Checked Windows parts thoroughly",
        [nameof(BrokerActionId.DismRestoreHealth)] = "Repaired Windows from Windows Update",
        [nameof(BrokerActionId.DismStartComponentCleanup)] = "Removed replaced parts of Windows",
        [nameof(BrokerActionId.CleanupWindowsTempAndDeliveryOpt)] = "Removed old files of Windows",
        [nameof(BrokerActionId.RemovePreviousWindows)] = "Deleted the previous Windows",
        [nameof(BrokerActionId.OptimizeSystemDrive)] = "Optimized the drive",
        [nameof(BrokerActionId.ExportDriversBackup)] = "Saved a copy of the drivers",
        [nameof(BrokerActionId.SfcVerifyOnly)] = "Checked Windows files",
        [nameof(BrokerActionId.SfcScanNow)] = "Repaired Windows files",
        [nameof(BrokerActionId.CreateRestorePoint)] = "Made a restore point",
        [nameof(BrokerActionId.WingetInstallPackage)] = "Installed with WinGet",
        [nameof(BrokerActionId.WingetUpgradePackage)] = "Updated with WinGet",
        [nameof(BrokerActionId.WingetRollbackPackage)] = "Went back a version with WinGet",
        [nameof(BrokerActionId.WingetUninstallPackage)] = "Uninstalled with WinGet",
        [nameof(BrokerActionId.ChocoInstallPackage)] = "Installed with Chocolatey",
        [nameof(BrokerActionId.ChocoUpgradePackage)] = "Updated with Chocolatey",
        [nameof(BrokerActionId.ChocoRollbackPackage)] = "Went back a version with Chocolatey",
        [nameof(BrokerActionId.ChocoUninstallPackage)] = "Uninstalled with Chocolatey",
        [nameof(BrokerActionId.PowerShellUpdateModule)] = "Updated with PowerShell",
        [nameof(BrokerActionId.PowerShellRollbackModule)] = "Went back a version with PowerShell",
        [nameof(BrokerActionId.PowerShellUninstallModule)] = "Uninstalled with PowerShell",
        [nameof(BrokerActionId.AptUpgradePackage)] = "Updated with apt",
        [nameof(BrokerActionId.AptRollbackPackage)] = "Went back a version with apt",
        [nameof(BrokerActionId.AptRemovePackage)] = "Uninstalled with apt",
        [nameof(BrokerActionId.DnfUpgradePackage)] = "Updated with dnf",
        [nameof(BrokerActionId.DnfRollbackPackage)] = "Went back a version with dnf",
        [nameof(BrokerActionId.DnfRemovePackage)] = "Uninstalled with dnf",
        [nameof(BrokerActionId.PacmanUpgradePackage)] = "Updated with pacman",
        [nameof(BrokerActionId.PacmanRemovePackage)] = "Uninstalled with pacman",
        [nameof(BrokerActionId.SnapRefreshPackage)] = "Updated with snap",
        [nameof(BrokerActionId.SnapRevertPackage)] = "Went back a version with snap",
        [nameof(BrokerActionId.SnapRemovePackage)] = "Uninstalled with snap",
        [nameof(BrokerActionId.MacSoftwareUpdateInstall)] = "Installed macOS updates",
        [nameof(BrokerActionId.WslUpdate)] = "Updated Linux on Windows",
        [nameof(BrokerActionId.WslDistroUpdate)] = "Updated the packages of a Linux system",
        [nameof(BrokerActionId.ScheduleScanTask)] = "Planned a scan",
        [nameof(BrokerActionId.ScheduleUnattendedUpdateTask)] = "Planned updates",
        [nameof(BrokerActionId.RemoveScheduledScanTask)] = "Removed the planned scan",
        [nameof(BrokerActionId.RemoveAutoUpdateTask)] = "Removed the planned updates",
        [nameof(BrokerActionId.EnableLsaRunAsPpl)] = "Turned on the guard of sign-in secrets",
        [nameof(BrokerActionId.EnableCoreDefenderAsrAudit)] = "Started to write down what would be blocked",
        [nameof(BrokerActionId.CollectPrivilegedHardwareProbe)] = "Checked as administrator",
        [nameof(BrokerActionId.WindowsDriverInstall)] = "Installed a driver",
        [nameof(BrokerActionId.ProtectionTurnOn)] = "Turned on a protection",
        [nameof(BrokerActionId.ProtectionUndo)] = "Undid a protection",
        [nameof(BrokerActionId.SetAsideProgramFolder)] = "Moved a program folder aside",
        [nameof(BrokerActionId.PutBackProgramFolder)] = "Put a program folder back",
        [nameof(BrokerActionId.DeleteSetAsideFolder)] = "Deleted a folder that was set aside",
        [nameof(BrokerActionId.TurnOffFirewallRule)] = "Turned off a firewall rule",
        [nameof(BrokerActionId.TurnOnFirewallRule)] = "Turned on a firewall rule",
        [nameof(BrokerActionId.DeleteFirewallRule)] = "Deleted a firewall rule",
        [nameof(BrokerActionId.CloseFirewallDoor)] = "Removed a firewall permission",
        [nameof(BrokerActionId.BlockBadNetworks)] = "Blocked known attackers",
        [nameof(BrokerActionId.UnblockBadNetworks)] = "Stopped blocking known attackers",
        [nameof(BrokerActionId.LockPublicNetworks)] = "Locked this PC in public networks",
        [nameof(BrokerActionId.UnlockPublicNetworks)] = "Unlocked this PC in public networks",
        [nameof(BrokerActionId.SafeLookupsOn)] = "Turned on safer website lookups",
        [nameof(BrokerActionId.SafeLookupsOff)] = "Put the website lookups back",
        [nameof(BrokerActionId.CutOffProgram)] = "Cut a program off the network",
        [nameof(BrokerActionId.GiveProgramInternet)] = "Gave a program its network back"
    };

    /// <summary>These only look, or save something for the person. Nothing on the PC works differently afterwards.</summary>
    private static readonly HashSet<string> LooksOnly = new(StringComparer.Ordinal)
    {
        "CopyAiBrief", "ExportHtmlReport", "ExportAiBriefJson", "ExportFullReportJson", "ExportPdfReport", "ExportMarkdownSummary", "ExportPlainTextReport", "ExportCsvInventory", "ExportSupportBundleZip", "DeviceScanOffline", "DeviceScanOnline", "ChronologicalPipelineDryRun", "SaveManifestBaseline", "ImportManifestJson", "RefreshSecurityList", "RefreshOsv", "LocalNotification", "CheckForAppUpdates",
        nameof(BrokerActionId.DismCheckHealth), nameof(BrokerActionId.DismScanHealth), nameof(BrokerActionId.SfcVerifyOnly), nameof(BrokerActionId.CollectPrivilegedHardwareProbe)
    };

    // Together with the name of the package manager, such as "Upgrade_winget"
    private static readonly (string Start, string Words)[] WithSource = [("Upgrade_", "Updated with"), ("Uninstall_", "Uninstalled with"), ("Rollback_", "Went back a version with")];

    public static bool IsKnown(string action) => Words.ContainsKey(action) || WithSource.Any(w => action.StartsWith(w.Start, StringComparison.Ordinal));

    /// <summary>What was done. An action without words is shown as it is and never left out.</summary>
    public static string Of(string action)
    {
        ArgumentNullException.ThrowIfNull(action);
        if (Words.TryGetValue(action, out var words)) return words;
        if (action == "Uninstall_Windows") return "Uninstalled with its own uninstaller";
        var (start, said) = WithSource.FirstOrDefault(w => action.StartsWith(w.Start, StringComparison.Ordinal));
        return start is null ? action : $"{said} {SourceNames.Of(action[start.Length..])}";
    }

    public static bool IsChange(string action) => !LooksOnly.Contains(action);

    public static bool Worked(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.VerificationStatus != "Failed" && !record.Result.StartsWith("Failed", StringComparison.Ordinal) && record.Result is not ("Cancelled" or "Rejected" or "PutOff" or "Skipped");
    }

    /// <summary>How it ended.</summary>
    public static string ResultOf(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.Result switch
        {
            "" => "Not recorded",
            "Succeeded" => "Done",
            "Cancelled" => "Stopped",
            "Skipped" => "Left out",
            "PutOff" => "Put off",
            "Rejected" => "Not accepted",
            "Recovered" => "Started again",
            "UpdateAvailable" => "A newer version exists",
            "UpToDate" => "It is the newest version",
            _ when record.Result.StartsWith("Failed", StringComparison.Ordinal) => "Did not work",
            _ => record.Result
        };
    }

    /// <summary>Whether LocalGuard looked afterwards if it really worked. Empty when there was nothing to look at.</summary>
    public static string ProofOf(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.VerificationStatus switch
        {
            "Verified" => "Yes",
            "Partial" => "Only in part",
            "Unverified" or "Unknown" => "It could not be proven",
            "PendingRescan" or "PendingVerification" => "The next scan shows it",
            _ => string.Empty
        };
    }

    public static string PermissionOf(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return record.PrivilegeLevel switch
        {
            "StandardUser" => "Not needed",
            "MixedStandardAndBroker" or "LeastPrivilegeSingleBatch" => "Only where it was needed",
            _ => "As administrator"
        };
    }
}
