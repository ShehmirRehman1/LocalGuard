using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>Things a question is about, each on its own line.</summary>
/// <param name="Heading">Empty when the title of the question says it.</param>
public sealed record QuestionList(string Heading, IReadOnlyList<TodoThing> Things);

/// <summary>What a person reads before a change: what happens, what stays, what Windows will ask, and the way back.</summary>
public sealed record Question
{
    public required string Title { get; init; }

    /// <summary>What it is about, such as the name of an app. Empty when the title says it.</summary>
    public string Target { get; init; } = string.Empty;
    public required string WhatChanges { get; init; }
    public IReadOnlyList<QuestionList> Lists { get; init; } = [];
    public required string Stays { get; init; }

    /// <summary>Whether Windows asks for permission, and how long it takes.</summary>
    public required string Permission { get; init; }

    /// <summary>What the permission window of Windows will look like. Null when none is expected.</summary>
    public string? WindowsAsks { get; init; }
    public required string Undo { get; init; }

    /// <summary>The word on the button.</summary>
    public required string Verb { get; init; }
    public bool IsDestructive { get; init; }

    public static Question For(BrokerActionId action, string? targetId, string reason)
    {
        if (action is BrokerActionId.ProtectionTurnOn or BrokerActionId.ProtectionUndo && ProtectionCatalog.Find(targetId) is { } protection)
        {
            return For(protection, isUndo: action == BrokerActionId.ProtectionUndo);
        }

        var guide = AppGuide.Find(action);
        var isUninstall = action is BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage;
        var looksOnly = action is BrokerActionId.SfcVerifyOnly or BrokerActionId.DismCheckHealth or BrokerActionId.DismScanHealth or BrokerActionId.CollectPrivilegedHardwareProbe or BrokerActionId.DefenderQuickScan;
        return new Question
        {
            Title = TitleOf(action, guide),
            Target = targetId ?? string.Empty,
            WhatChanges = AppGuide.WhatHappens(action) ?? reason,
            Stays = action == BrokerActionId.RemovePreviousWindows ? "The Windows you use now, your apps and your files. Files from before the big update that were not carried over are deleted, so look first whether you miss any."
                : isUninstall ? "Your files and all other apps."
                : looksOnly ? "Everything. This only looks."
                : "Your files, apps and saved passwords.",
            Permission = $"Windows asks once. Takes {TimeOf(action)}.",
            WindowsAsks = AdminPrompt.ForHelper(),
            Undo = AppGuide.UndoOf(action) ?? (looksOnly ? "Nothing to undo." : isUninstall ? "Install the app again to get it back." : $"{AppGuide.PlaceOf(ScreenNames.Activity, TabNames.DoneByLocalGuard)} lists it."),
            Verb = VerbOf(action, guide),
            Lists = MayStopOf(action) is { } text ? [MayStop(text)] : [],
            IsDestructive = isUninstall || action is BrokerActionId.RemovePreviousWindows
        };
    }

    private static Question For(ProtectionSetting setting, bool isUndo) => new()
    {
        Title = isUndo ? "Turn off this protection?" : "Turn on this protection?",
        Target = setting.Title,
        WhatChanges = isUndo ? $"This setting goes back to what it was before LocalGuard changed it. {setting.OffText}" : setting.WhatChanges,
        Lists = isUndo ? [] : [MayStop(setting.MayBreak)],
        Stays = "All other settings, your files and your apps.",
        Permission = "Windows asks once. Takes some seconds.",
        WindowsAsks = AdminPrompt.ForHelper(),
        Undo = isUndo ? "Turn it on again at any time." : "Turn it off again with the same switch.",
        Verb = isUndo ? ButtonNames.TurnOff : ButtonNames.TurnOn
    };

    private static QuestionList MayStop(string text) => new("What may stop working", [new TodoThing(text, string.Empty)]);

    private static string? MayStopOf(BrokerActionId action) => action switch
    {
        BrokerActionId.LockPublicNetworks => "Sharing files and playing with others in the same public network. This is also true at home, while Windows treats your own network as public.",
        BrokerActionId.SafeLookupsOn => "Names that only a company network knows, and some sign-in pages of hotels.",
        _ => null
    };

    private static string TitleOf(BrokerActionId action, GuideEntry? guide) => action switch
    {
        BrokerActionId.SfcVerifyOnly => "Check the files of Windows?",
        BrokerActionId.SfcScanNow => "Repair the files of Windows?",
        BrokerActionId.DismCheckHealth => "Check the parts of Windows quickly?",
        BrokerActionId.DismScanHealth => "Check the parts of Windows thoroughly?",
        BrokerActionId.DismRestoreHealth => "Repair the parts of Windows?",
        BrokerActionId.DismStartComponentCleanup => "Remove replaced parts of Windows?",
        BrokerActionId.CleanupWindowsTempAndDeliveryOpt => "Remove old files of Windows?",
        BrokerActionId.RemovePreviousWindows => "Delete the previous Windows?",
        BrokerActionId.OptimizeSystemDrive => "Optimize the drive?",
        BrokerActionId.CollectPrivilegedHardwareProbe => "Look at what needs permission?",
        BrokerActionId.ExportDriversBackup => "Save a copy of the drivers?",
        BrokerActionId.CreateRestorePoint => "Make a restore point?",
        BrokerActionId.DefenderQuickScan => "Scan for malware?",
        BrokerActionId.DefenderUpdateSignatures => "Update the virus list?",
        BrokerActionId.EnableDefenderPuaProtection => "Block unwanted apps?",
        BrokerActionId.EnableFirewallAllProfiles => "Turn on Windows Firewall?",
        BrokerActionId.EnableLsaRunAsPpl => "Guard your sign-in secrets?",
        BrokerActionId.DisableSmbV1 => "Turn off old file sharing?",
        BrokerActionId.EnableCoreDefenderAsrAudit => "Write down risky behavior?",
        BrokerActionId.WindowsUpdateInstall => "Install the Windows updates?",
        BrokerActionId.WindowsDriverInstall => "Install this driver?",
        BrokerActionId.WslUpdate => "Update Linux on Windows?",
        BrokerActionId.WslDistroUpdate => "Update the Linux packages?",
        BrokerActionId.BlockBadNetworks => "Block known attackers?",
        BrokerActionId.UnblockBadNetworks => "Stop blocking known attackers?",
        BrokerActionId.LockPublicNetworks => "Lock this PC in public networks?",
        BrokerActionId.UnlockPublicNetworks => "Let firewall permissions count in public networks again?",
        BrokerActionId.SafeLookupsOn => "Let Quad9 find websites?",
        BrokerActionId.SafeLookupsOff => "Find websites as before?",
        BrokerActionId.CutOffProgram => "Cut off this program?",
        BrokerActionId.GiveProgramInternet => "Give this program its network back?",
        BrokerActionId.CloseFirewallDoor => "Remove this firewall permission?",
        BrokerActionId.WingetUpgradePackage or BrokerActionId.ChocoUpgradePackage => "Update this app?",
        BrokerActionId.WingetInstallPackage or BrokerActionId.ChocoInstallPackage => "Install this app?",
        BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage => "Uninstall this app?",
        _ => $"{guide?.Button ?? "Go on"}?"
    };

    private static string TimeOf(BrokerActionId action) => action switch
    {
        BrokerActionId.SfcScanNow or BrokerActionId.DismRestoreHealth => "5 to 15 minutes",
        BrokerActionId.DismScanHealth or BrokerActionId.SfcVerifyOnly => "2 to 5 minutes",
        BrokerActionId.DismStartComponentCleanup => "2 to 6 minutes",
        BrokerActionId.RemovePreviousWindows or BrokerActionId.WindowsUpdateInstall or BrokerActionId.WindowsDriverInstall => "2 to 15 minutes",
        BrokerActionId.ExportDriversBackup or BrokerActionId.CreateRestorePoint => "about a minute",
        BrokerActionId.DefenderQuickScan => "1 to 3 minutes",
        _ => "less than a minute"
    };

    /// <summary>The word on the button, short enough for a row of a list.</summary>
    public static string VerbOf(BrokerActionId action) => VerbOf(action, AppGuide.Find(action));

    private static string VerbOf(BrokerActionId action, GuideEntry? guide) => action switch
    {
        BrokerActionId.ProtectionTurnOn or BrokerActionId.EnableFirewallAllProfiles or BrokerActionId.EnableDefenderPuaProtection or BrokerActionId.EnableLsaRunAsPpl or BrokerActionId.EnableCoreDefenderAsrAudit => ButtonNames.TurnOn,
        BrokerActionId.DisableSmbV1 => ButtonNames.TurnOff,
        BrokerActionId.SfcScanNow or BrokerActionId.DismRestoreHealth => "Repair",
        BrokerActionId.SfcVerifyOnly or BrokerActionId.DismCheckHealth or BrokerActionId.DismScanHealth or BrokerActionId.CollectPrivilegedHardwareProbe => "Check",
        BrokerActionId.DefenderQuickScan => "Scan",
        BrokerActionId.DismStartComponentCleanup or BrokerActionId.CleanupWindowsTempAndDeliveryOpt => "Remove",
        BrokerActionId.RemovePreviousWindows => "Delete",
        BrokerActionId.OptimizeSystemDrive => "Optimize",
        BrokerActionId.ExportDriversBackup => "Save",
        BrokerActionId.CreateRestorePoint => "Make",
        BrokerActionId.WingetUninstallPackage or BrokerActionId.ChocoUninstallPackage => "Uninstall",
        BrokerActionId.WingetUpgradePackage or BrokerActionId.ChocoUpgradePackage or BrokerActionId.DefenderUpdateSignatures or BrokerActionId.WslUpdate or BrokerActionId.WslDistroUpdate => ButtonNames.Update,
        BrokerActionId.WindowsUpdateInstall or BrokerActionId.WindowsDriverInstall or BrokerActionId.WingetInstallPackage or BrokerActionId.ChocoInstallPackage => "Install",
        _ => guide?.Button ?? "Continue"
    };
}
