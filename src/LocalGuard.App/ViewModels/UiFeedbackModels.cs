using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

public enum ToastSeverity
{
    Info,
    Success,
    Warning,
    Error
}

public sealed record ToastNotification(
    string Message,
    ToastSeverity Severity,
    string? Title = null);

public enum ViewDataState
{
    NotScanned,
    Scanning,
    OfflineOnly,
    EmptyClean,
    EmptyFiltered,
    Populated,
    Error
}

public sealed record ActionConfirmationSpec
{
    public string Title { get; init; } = "Confirm Action";
    public string Target { get; init; } = "This PC";
    public SafetyClassification Safety { get; init; } = SafetyClassification.Elevated;
    public string WhatChanges { get; init; } = string.Empty;
    public string WhatStaysUntouched { get; init; } = "Your personal files, documents, browser logins, and passwords are never modified.";
    public string ElevationNote { get; init; } = "May ask for Windows Administrator permission once.";
    /// <summary>What the Windows permission window will look like. Null when none is expected.</summary>
    public string? AdminPromptNote { get; init; }
    public string UndoNote { get; init; } = "Recorded in Activity → Audit Trail.";
    public string ConfirmVerb { get; init; } = "Continue";
    public bool IsDestructive { get; init; }

    public static ActionConfirmationSpec FromBrokerAction(BrokerActionId action, string? targetId, string reason)
    {
        if (action is BrokerActionId.ProtectionTurnOn or BrokerActionId.ProtectionUndo && ProtectionCatalog.Find(targetId) is { } protection)
        {
            return FromProtection(protection, isUndo: action == BrokerActionId.ProtectionUndo);
        }

        var descriptor = LocalGuardActionCatalog.ResolveForBrokerAction(action);
        var title = action switch
        {
            BrokerActionId.SfcVerifyOnly => "Verify Windows System Files",
            BrokerActionId.SfcScanNow => "Repair Windows System Files",
            BrokerActionId.DismCheckHealth => "Quick System Image Check",
            BrokerActionId.DismScanHealth => "Deep System Image Scan",
            BrokerActionId.DismRestoreHealth => "Repair Windows System Image",
            BrokerActionId.DismStartComponentCleanup => "Remove Outdated Update Files",
            BrokerActionId.CleanupWindowsTempAndDeliveryOpt => "Clean Windows Temp Files",
            BrokerActionId.RemovePreviousWindows => "Remove the Previous Windows",
            BrokerActionId.OptimizeSystemDrive => "Optimize System Drive (TRIM)",
            BrokerActionId.CollectPrivilegedHardwareProbe => "Check Firmware, SMART & TPM",
            BrokerActionId.ExportDriversBackup => "Back Up Device Drivers",
            BrokerActionId.CreateRestorePoint => "Create System Restore Point",
            BrokerActionId.DefenderQuickScan => "Run Defender Malware Scan",
            BrokerActionId.DefenderUpdateSignatures => "Update Defender Definitions",
            BrokerActionId.EnableDefenderPuaProtection => "Turn On Potentially Unwanted App Blocking",
            BrokerActionId.EnableFirewallAllProfiles => "Turn On Windows Firewall",
            BrokerActionId.EnableLsaRunAsPpl => "Turn On Credential Protection (LSA)",
            BrokerActionId.DisableSmbV1 => "Disable Legacy SMBv1 Protocol",
            BrokerActionId.EnableCoreDefenderAsrAudit => "Enable Exploit Protection (Audit Mode)",
            BrokerActionId.WindowsUpdateInstall => "Install Windows Updates",
            BrokerActionId.WindowsDriverInstall => "Install Driver",
            BrokerActionId.WslUpdate => "Update WSL Kernel",
            BrokerActionId.WslDistroUpdate => "Update Linux Packages in WSL",
            BrokerActionId.ScheduleScanTask => "Schedule Automatic LocalGuard Scans",
            BrokerActionId.ScheduleUnattendedUpdateTask => "Schedule Automatic Safe Updates",
            BrokerActionId.RemoveScheduledScanTask => "Remove Scheduled Scan Task",
            BrokerActionId.RemoveAutoUpdateTask => "Remove Scheduled Auto-Update Task",
            BrokerActionId.WingetUpgradePackage or BrokerActionId.ChocoUpgradePackage => "Update Package",
            BrokerActionId.WingetInstallPackage or BrokerActionId.ChocoInstallPackage => "Install Package",
            BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage => "Uninstall Package",
            _ => descriptor?.ButtonLabel ?? action.ToString()
        };

        var duration = action switch
        {
            BrokerActionId.SfcScanNow or BrokerActionId.DismRestoreHealth => "~5–15 min",
            BrokerActionId.DismScanHealth or BrokerActionId.SfcVerifyOnly => "~2–5 min",
            BrokerActionId.DismStartComponentCleanup => "~2–6 min",
            BrokerActionId.RemovePreviousWindows => "~2–15 min",
            BrokerActionId.ExportDriversBackup => "~30–90 sec",
            BrokerActionId.WindowsUpdateInstall or BrokerActionId.WindowsDriverInstall => "~2–15 min",
            BrokerActionId.DefenderQuickScan => "~1–3 min",
            BrokerActionId.CreateRestorePoint => "~15–60 sec",
            _ => "~10–30 sec"
        };

        var isReadOnly = action is BrokerActionId.SfcVerifyOnly or BrokerActionId.DismCheckHealth or BrokerActionId.DismScanHealth or BrokerActionId.CollectPrivilegedHardwareProbe;
        var isUninstall = action is BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage;
        var isDestructive = isUninstall || action is BrokerActionId.RemovePreviousWindows or BrokerActionId.RemoveScheduledScanTask or BrokerActionId.RemoveAutoUpdateTask;
        var requiresAdmin = descriptor?.RequiresAdmin ?? true;
        var reversible = descriptor?.Reversible ?? false;

        var safety = isDestructive
            ? SafetyClassification.Destructive
            : isReadOnly
                ? SafetyClassification.ReadOnly
                : requiresAdmin
                    ? SafetyClassification.Elevated
                    : SafetyClassification.Routine;

        var confirmVerb = action switch
        {
            BrokerActionId.SfcScanNow or BrokerActionId.DismRestoreHealth => "Run Repair",
            BrokerActionId.DismStartComponentCleanup or BrokerActionId.CleanupWindowsTempAndDeliveryOpt => "Clean Files",
            BrokerActionId.ExportDriversBackup => "Back Up Drivers",
            BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage => "Uninstall",
            BrokerActionId.WingetUpgradePackage or BrokerActionId.ChocoUpgradePackage => "Update",
            BrokerActionId.WindowsUpdateInstall => "Install Updates",
            BrokerActionId.WindowsDriverInstall => "Install Driver",
            BrokerActionId.RemoveScheduledScanTask or BrokerActionId.RemoveAutoUpdateTask => "Remove Task",
            BrokerActionId.ScheduleScanTask or BrokerActionId.ScheduleUnattendedUpdateTask => "Save Schedule",
            _ => descriptor?.ButtonLabel ?? "Continue"
        };

        return new ActionConfirmationSpec
        {
            Title = title,
            Target = string.IsNullOrWhiteSpace(targetId) ? "This PC (Windows)" : targetId,
            Safety = safety,
            WhatChanges = descriptor?.PlainPurpose ?? reason,
            WhatStaysUntouched = action == BrokerActionId.RemovePreviousWindows
                ? "The Windows you use now, your apps and your files are not touched. Files from before the big update that were not carried over are deleted, so look first whether you miss any."
                : isUninstall
                ? "Your personal files and other apps stay untouched. Settings saved in your user profile may remain."
                : "Your personal files, documents, installed apps, and saved passwords are never modified.",
            ElevationNote = requiresAdmin
                ? $"Requires Windows Admin permission (1 prompt) · Est. {duration}"
                : $"Runs as standard user · Est. {duration}",
            AdminPromptNote = requiresAdmin ? AdminPrompt.ForHelper() : null,
            UndoNote = action == BrokerActionId.RemovePreviousWindows
                ? "Cannot be undone. You can no longer go back to the previous Windows."
                : reversible
                ? "Reversible — can be changed back or restored later."
                : isReadOnly
                    ? "Read-only inspection — no system files or settings are modified."
                    : isUninstall
                        ? "Can be reinstalled anytime through its package manager."
                        : action is BrokerActionId.DismStartComponentCleanup or BrokerActionId.CleanupWindowsTempAndDeliveryOpt
                            ? "Permanent cleanup of temporary/superseded files (safe to re-download if needed)."
                            : action is BrokerActionId.SfcScanNow or BrokerActionId.DismRestoreHealth
                                ? "Repairs Windows system files in place. Create a Restore Point first if you want a full system rollback."
                                : action is BrokerActionId.OptimizeSystemDrive
                                    ? "Routine SSD/disk maintenance; no files are removed."
                                    : "Changes are logged in Activity → Audit Trail.",
            ConfirmVerb = confirmVerb,
            IsDestructive = isDestructive
        };
    }

    private static ActionConfirmationSpec FromProtection(ProtectionSetting setting, bool isUndo) => new()
    {
        Title = isUndo ? "Put Protection Back As It Was" : "Turn On Protection",
        Target = setting.Title,
        Safety = SafetyClassification.Elevated,
        WhatChanges = isUndo ? $"This setting goes back to what it was before LocalGuard changed it. {setting.OffText}" : $"{setting.WhatChanges}\nWhat may stop working: {setting.MayBreak}",
        WhatStaysUntouched = "Only this one Windows setting changes. Your files, apps, and saved passwords are not touched.",
        ElevationNote = "Requires Windows Admin permission (1 prompt) · Est. ~10 sec",
        AdminPromptNote = AdminPrompt.ForHelper(),
        UndoNote = isUndo ? "You can turn it on again at any time." : "Reversible. Use Undo next to this setting to put the old value back.",
        ConfirmVerb = isUndo ? "Undo" : "Turn On"
    };

    public static ActionConfirmationSpec FromBasic(
        string title,
        string target,
        SafetyClassification safety,
        string reason)
    {
        var isUninstall = title.Contains("Uninstall", StringComparison.OrdinalIgnoreCase);
        var isDelete = title.Contains("Delete", StringComparison.OrdinalIgnoreCase) || isUninstall;
        var verb = isUninstall ? "Uninstall"
            : title.Contains("Clean", StringComparison.OrdinalIgnoreCase) ? "Clean Selected"
            : title.Contains("Restore", StringComparison.OrdinalIgnoreCase) ? "Restore"
            : title.Contains("Rollback", StringComparison.OrdinalIgnoreCase) ? "Roll Back"
            : title.Contains("Upgrade", StringComparison.OrdinalIgnoreCase) || title.Contains("Update", StringComparison.OrdinalIgnoreCase) ? "Update"
            : title.Contains("Disable", StringComparison.OrdinalIgnoreCase) ? "Disable"
            : title.Contains("Enable", StringComparison.OrdinalIgnoreCase) ? "Enable"
            : "Continue";

        // Whether these need permission is only known once the apps have been looked up
        var mayAsk = title.Contains("Rollback", StringComparison.OrdinalIgnoreCase) || title.Contains("Pipeline", StringComparison.OrdinalIgnoreCase);

        return new ActionConfirmationSpec
        {
            Title = title,
            Target = string.IsNullOrWhiteSpace(target) ? "This PC" : target,
            Safety = safety,
            WhatChanges = reason,
            WhatStaysUntouched = isUninstall
                ? "Your documents, other installed apps, and system settings stay untouched."
                : "Your personal documents, photos, browser logins, and saved passwords stay untouched.",
            ElevationNote = mayAsk
                ? "Asks for Windows Admin permission once, unless every app is installed only for your account."
                : safety == SafetyClassification.Elevated
                ? "Requires Windows Admin permission (1 prompt)."
                : "Runs locally with your standard user permissions.",
            AdminPromptNote = mayAsk || safety == SafetyClassification.Elevated ? AdminPrompt.ForHelper(onlyIfNeeded: mayAsk) : null,
            UndoNote = title.Contains("PATH", StringComparison.OrdinalIgnoreCase)
                ? "Automatic backup saved — click Restore anytime to undo."
                : safety == SafetyClassification.PotentiallyDisruptive && title.Contains("Cache", StringComparison.OrdinalIgnoreCase)
                    ? "Deleted caches are re-downloaded automatically if ever needed again."
                    : "Every action is logged in Activity → Audit Trail.",
            ConfirmVerb = verb,
            IsDestructive = isDelete || safety == SafetyClassification.Destructive
        };
    }
}

public static class BrokerErrorTranslator
{
    public static string ToUserMessage(BrokerActionId action, string? rawSummary)
    {
        var raw = (rawSummary ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "The elevated action did not finish. Check Activity → Audit Trail for details.";
        }

        if (raw.Contains("canceled by the user", StringComparison.OrdinalIgnoreCase) ||
            raw.Contains("cancelled by the user", StringComparison.OrdinalIgnoreCase) ||
            raw.Contains("prompt was cancelled", StringComparison.OrdinalIgnoreCase) ||
            raw.Contains("1223", StringComparison.OrdinalIgnoreCase))
        {
            return "Administrator prompt was canceled. No changes were made.";
        }

        if (raw.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
            raw.Contains("privilege", StringComparison.OrdinalIgnoreCase) && raw.Contains("denied", StringComparison.OrdinalIgnoreCase))
        {
            return "Windows blocked the Administrator helper from starting. Try again and approve the Windows permission prompt, or run LocalGuard from a standard desktop session.";
        }

        if (raw.Contains("not found alongside the application", StringComparison.OrdinalIgnoreCase))
        {
            return "The security helper (LocalGuard.Broker) is missing from the app folder. Reinstall or rebuild LocalGuard to restore elevated actions.";
        }

        if (raw.Contains("failed to connect to pipe", StringComparison.OrdinalIgnoreCase) ||
            raw.Contains("timeout", StringComparison.OrdinalIgnoreCase))
        {
            return "Timed out waiting for the Administrator helper to respond. No partial batch steps were forced.";
        }

        // Strip verbose Windows process start paths so raw developer file paths never leak into user toasts
        if (raw.Contains("An error occurred trying to start process", StringComparison.OrdinalIgnoreCase))
        {
            return "Could not launch the Administrator helper for this action. Approve the Windows permission prompt and try again.";
        }

        return raw.Length > 180 ? raw[..177] + "…" : raw;
    }

    public static ToastSeverity ClassifyStatusMessage(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return ToastSeverity.Info;

        // Explicitly handle batch summaries with "0 failed" so successes never look like errors
        var hasZeroFailures = value.Contains("0 failed", StringComparison.OrdinalIgnoreCase) ||
                              value.Contains("0 error", StringComparison.OrdinalIgnoreCase);

        if (value.Contains("AttentionRequired", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("Needs Attention", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("Critical", StringComparison.OrdinalIgnoreCase))
        {
            return ToastSeverity.Warning;
        }

        if ((!hasZeroFailures && value.Contains("failed", StringComparison.OrdinalIgnoreCase)) ||
            value.Contains("Action did not complete", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("Broker action failed", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("Scan error", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("denied", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("not in the", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("export failed", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("import failed", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("error:", StringComparison.OrdinalIgnoreCase))
        {
            return ToastSeverity.Error;
        }

        if (value.Contains("rejected", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("cancelled", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("canceled", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("unable", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("blocked", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("invalid", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("could not", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("unavailable", StringComparison.OrdinalIgnoreCase))
        {
            return ToastSeverity.Warning;
        }

        if (value.Contains("copied", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("succeeded", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("complete", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("finished", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("saved", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("cleaned", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("restored", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("verified", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("pinned", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("excluded", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("healthy", StringComparison.OrdinalIgnoreCase))
        {
            return ToastSeverity.Success;
        }

        return ToastSeverity.Info;
    }
}
