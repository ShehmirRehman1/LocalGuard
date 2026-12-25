using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

// Apps, Storage and This PC
public static partial class AppGuide
{
    private static GuideEntry[] OfApps() =>
    [
        new("Uninstall", ScreenNames.Apps, TabNames.AllApps, ButtonNames.Uninstall, "On the page of one app. Removes it with its own uninstaller or its package manager, checks that it is gone and looks for what it left behind.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install the app again to get it back.") { IsBehindTheRow = true },
        new("SelectApps", ScreenNames.Apps, TabNames.AllApps, ButtonNames.Select, "Lets you tick several apps to uninstall."),
        new("UninstallTicked", ScreenNames.Apps, TabNames.AllApps, ButtonNames.UninstallTicked, "Removes all ticked apps one after the other, without questions where that is possible.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install the apps again to get them back."),
        new("OpenInstallFolder", ScreenNames.Apps, TabNames.AllApps, ButtonNames.OpenInstallFolder, "On the page of one app. Opens its folder in Explorer."),
        new("RuleForInstalledApp", ScreenNames.Apps, TabNames.AllApps, ButtonNames.UpdateThisApp, "On the page of one app. It can stay at its version or never update. It then gets no security fixes either.", GuideEffect.Changes, Undo: "Choose As usual again, or use Allow under Settings → Apps with a rule."),
        new("UninstallDuplicate", ScreenNames.Apps, TabNames.Duplicates, ButtonNames.Uninstall, "Removes one copy of an app that is installed more than once. The copy to keep is marked.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install that copy again to get it back."),
        new("MoveTickedAside", ScreenNames.Apps, TabNames.Leftovers, ButtonNames.MoveTickedAside, "Moves ticked leftovers of uninstalled apps to a safe place and turns off their firewall rules. Nothing is deleted yet.", GuideEffect.Changes, GuideAdmin.Maybe, "Put Back, on the same page.") { Actions = [BrokerActionId.SetAsideProgramFolder, BrokerActionId.TurnOffFirewallRule] },
        new("PutBack", ScreenNames.Apps, TabNames.Leftovers, ButtonNames.PutBack, "Puts a leftover back where it was. The app itself is not installed again.", GuideEffect.Changes, GuideAdmin.Maybe, "Move it aside again.") { Actions = [BrokerActionId.PutBackProgramFolder, BrokerActionId.TurnOnFirewallRule] },
        new("DeleteForGood", ScreenNames.Apps, TabNames.Leftovers, ButtonNames.DeleteForGood, "Deletes a leftover that was moved aside before.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone. It does not go to the Recycle Bin.") { Actions = [BrokerActionId.DeleteSetAsideFolder, BrokerActionId.DeleteFirewallRule] },
        new("UpdateLinuxPackages", ScreenNames.Apps, TabNames.DeveloperTools, ButtonNames.UpdateLinuxPackages, "Updates all packages inside this Linux system.", GuideEffect.Changes, GuideAdmin.Yes, "LocalGuard cannot undo this. The Linux system itself can install an older version of a package.") { Actions = [BrokerActionId.WslDistroUpdate] },
        new("ToggleAiServer", ScreenNames.Apps, TabNames.AiTools, ButtonNames.ToggleAiServer, "On the page of one server. Turns it on or off in the settings file of the AI tools. A copy of the file is saved first.", GuideEffect.Changes, Undo: "Use the same switch again.")
    ];

    private static GuideEntry[] OfStorage() =>
    [
        new("CleanSelected", ScreenNames.Storage, null, ButtonNames.CleanSelected, "Deletes the ticked temporary files. Sign-ins, saved passwords, browsing history and documents are not touched.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone, but apps make these files again when they need them."),
        new("CleanWindowsTemp", ScreenNames.Storage, null, SettingNames.CleanWindowsTemp, "When ticked, Clean also deletes old temporary files of Windows, old crash reports, and downloads that Windows shares with other PCs. Windows then asks for permission.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. Windows makes such files again when it needs them.") { Actions = [BrokerActionId.CleanupWindowsTempAndDeliveryOpt] },
        new("CleanWindowsParts", ScreenNames.Storage, null, SettingNames.CleanWindowsParts, "When ticked, Clean also deletes parts of Windows that newer updates have replaced. Takes 2 to 6 minutes. Windows then asks for permission.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. Windows no longer needs these files.") { Actions = [BrokerActionId.DismStartComponentCleanup] },
        new("RemoveOldWindows", ScreenNames.Storage, null, ButtonNames.RemoveOldWindows, "Deletes the previous Windows that was kept after a big update, through Windows' own Disk Cleanup. Often frees 10 to 30 GB. Only there while one is kept.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. You can no longer go back to the previous Windows.") { Actions = [BrokerActionId.RemovePreviousWindows] },
        new("CleanThisPlace", ScreenNames.Storage, TabNames.WhatIsCleaned, SettingNames.CleanThisPlace, "On the page of one place. Decides whether it is cleaned, also after planned updates.", GuideEffect.Changes, Undo: "Use the same switch again."),
        new("SearchBigFiles", ScreenNames.Storage, TabNames.BigFiles, ButtonNames.SearchBigFiles, "Lists the biggest files and folders of your account or a whole drive. A click on one shows it in Explorer. Deletes nothing."),
        new("LookInsideFolder", ScreenNames.Storage, TabNames.BigFiles, ButtonNames.LookInside, "Lists what is big inside this folder."),
        new("LookInsideRecycleBin", ScreenNames.Storage, TabNames.RecycleBin, ButtonNames.LookInside, "Opens the Recycle Bin."),
        new("EmptyRecycleBin", ScreenNames.Storage, TabNames.RecycleBin, ButtonNames.EmptyRecycleBin, "Deletes everything in your Recycle Bin. It can hold your own documents and photos, so look inside first.", GuideEffect.Deletes, Undo: "Cannot be undone.")
    ];

    private static GuideEntry[] OfThisPc() =>
    [
        new("ProbeFirmware", ScreenNames.ThisPc, TabNames.Drives, ButtonNames.ProbeFirmware, "Reads what Windows shows only to administrators: drive wear and temperature, security chip, drive encryption, places the antivirus skips and restore points. Changes nothing.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.CollectPrivilegedHardwareProbe] },
        new("VerifyFiles", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.VerifyFiles, "Looks for damaged Windows files. Repairs nothing. Takes 2 to 5 minutes.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.SfcVerifyOnly] },
        new("CheckHealth", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.CheckHealth, "Reads whether Windows already knows of damage to itself. Takes seconds and repairs nothing.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.DismCheckHealth] },
        new("ScanHealth", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.ScanHealth, "Searches the store of Windows parts for damage. Repairs nothing. Takes 2 to 5 minutes.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.DismScanHealth] },
        new("RunRepair", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.RunRepair, "Finds damaged Windows files and replaces them with good ones. Takes 5 to 15 minutes. If it cannot repair all, use Repair from Windows Update and then this again.", GuideEffect.Changes, GuideAdmin.Yes, "Not possible for single files. Make a restore point first if you want a way back.") { Actions = [BrokerActionId.SfcScanNow] },
        new("RestoreImage", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.RestoreImage, "Repairs the store of Windows parts with good copies from Windows Update. Takes 5 to 15 minutes.", GuideEffect.Changes, GuideAdmin.Yes, "Not possible for single files. Make a restore point first if you want a way back.") { Actions = [BrokerActionId.DismRestoreHealth] },
        new("OptimizeDrive", ScreenNames.ThisPc, TabNames.WindowsFiles, ButtonNames.OptimizeDrive, "Runs the drive care that Windows also does by itself. No file is removed. Takes 1 to 5 minutes.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Files stay as they are.") { Actions = [BrokerActionId.OptimizeSystemDrive] },
        new("CleanPath", ScreenNames.ThisPc, TabNames.PathFolders, ButtonNames.CleanPath, "Removes doubled and missing folders from your own PATH, the list where Windows looks for commands. The PATH of the whole PC is not touched.", GuideEffect.Changes, Undo: "Undo Cleaning, on the same page, brings the saved copy back."),
        new("RestorePath", ScreenNames.ThisPc, TabNames.PathFolders, ButtonNames.RestorePath, "Brings back your PATH as it was before the last cleaning.", GuideEffect.Changes, Undo: "Clean the PATH again."),
        new("CreateRestorePoint", ScreenNames.ThisPc, TabNames.RestorePoints, ButtonNames.CreateRestorePoint, "Saves the state of Windows and its settings, so that you can go back. Your own files are not part of it.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Windows deletes old restore points by itself.") { Actions = [BrokerActionId.CreateRestorePoint] },
        new("GoBackToRestorePoint", ScreenNames.ThisPc, TabNames.RestorePoints, ButtonNames.GoBackToRestorePoint, "Opens System Restore of Windows, where you choose a restore point. Windows then restarts the PC."),
        new("BackupDrivers", ScreenNames.ThisPc, TabNames.Drivers, ButtonNames.BackupDrivers, "Saves a copy of all device drivers that did not come with Windows. Good before a new graphics driver or a big Windows update.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.ExportDriversBackup] },
        new("OpenDeviceManager", ScreenNames.ThisPc, TabNames.Drivers, ButtonNames.OpenDeviceManager, "On the page of a driver or of a saved copy. Opens the list of devices of Windows, where you can go back to an older driver or use a saved one."),
        new("SaveListOfThisPc", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.SaveListOfThisPc, "Remembers which apps are installed now."),
        new("SaveListToFile", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.SaveToFile, "Saves the list as a file, to take it to another PC."),
        new("OpenListFile", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.OpenFile, "Opens a list from another PC and shows which apps are missing here."),
        new("DeleteList", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.DeleteList, "On the page of one list. Deletes the list. Apps are not touched.", GuideEffect.Deletes, Undo: "Cannot be undone. Save a new list instead."),
        new("InstallAllOfList", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.InstallAllOfList, "On the page of one list. Installs all apps that are missing here, in their newest version.", GuideEffect.Changes, GuideAdmin.Maybe, "Uninstall the app under Apps → All apps."),
        new("InstallOne", ScreenNames.ThisPc, TabNames.SetupLists, ButtonNames.InstallOne, "On the page of one list. Installs this one missing app.", GuideEffect.Changes, GuideAdmin.Maybe, "Uninstall the app under Apps → All apps.")
    ];
}
