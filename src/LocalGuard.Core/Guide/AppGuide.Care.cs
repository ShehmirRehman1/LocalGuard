using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

// Applications, Hardware, Cleanup & Repair and Recovery
public static partial class AppGuide
{
    private static GuideEntry[] AppsAndHardware() =>
    [
        new("Uninstall", ScreenNames.Applications, TabNames.Installed, ButtonNames.Uninstall, "Removes the selected app with its own uninstaller or its package manager, checks that it is gone and looks for what it left behind.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install the app again to get it back."),
        new("UninstallTicked", ScreenNames.Applications, TabNames.Installed, ButtonNames.UninstallTicked, "Removes all ticked apps one after the other, without questions where that is possible.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install the apps again to get them back.") { IsInHeader = true },
        new("OpenInstallFolder", ScreenNames.Applications, TabNames.Installed, ButtonNames.OpenInstallFolder, "Opens the folder of the app in Explorer."),
        new("PinVersion", ScreenNames.Applications, TabNames.Installed, ButtonNames.PinVersion, "Keeps the app at its version. It then also gets no security fixes.", GuideEffect.Changes, Undo: "Updates → Apps with a rule → Allow."),
        new("PinDuplicate", ScreenNames.Applications, TabNames.Duplicates, ButtonNames.Pin, "Keeps one copy at its version, so that two package managers do not overwrite each other.", GuideEffect.Changes, Undo: "Unpin, on the same tab."),
        new("UninstallDuplicate", ScreenNames.Applications, TabNames.Duplicates, ButtonNames.Uninstall, "Removes one copy of an app that is installed more than once.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone here. Install that copy again to get it back."),
        new("UnpinDuplicate", ScreenNames.Applications, TabNames.Duplicates, ButtonNames.Unpin, "The app gets updates again.", GuideEffect.Changes, Undo: "Pin the app again."),
        new("MoveTickedAside", ScreenNames.Applications, TabNames.Leftovers, ButtonNames.MoveTickedAside, "Moves ticked leftovers of uninstalled apps to a safe place and turns off their firewall rules. Nothing is deleted yet.", GuideEffect.Changes, GuideAdmin.Maybe, "Put Back, on the same tab.") { Actions = [BrokerActionId.SetAsideProgramFolder, BrokerActionId.TurnOffFirewallRule] },
        new("PutBack", ScreenNames.Applications, TabNames.Leftovers, ButtonNames.PutBack, "Puts a leftover back where it was. The app itself is not installed again.", GuideEffect.Changes, GuideAdmin.Maybe, "Move it aside again.") { Actions = [BrokerActionId.PutBackProgramFolder, BrokerActionId.TurnOnFirewallRule] },
        new("DeleteForGood", ScreenNames.Applications, TabNames.Leftovers, ButtonNames.DeleteForGood, "Deletes a leftover that was moved aside before.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone. It does not go to the Recycle Bin.") { Actions = [BrokerActionId.DeleteSetAsideFolder, BrokerActionId.DeleteFirewallRule] },
        new("UpdateLinuxPackages", ScreenNames.Applications, TabNames.WslAndAi, ButtonNames.UpdateLinuxPackages, "Updates all packages inside this Linux system.", GuideEffect.Changes, GuideAdmin.Yes, "LocalGuard cannot undo this. The Linux system itself can install an older version of a package.") { Actions = [BrokerActionId.WslDistroUpdate] },
        new("ToggleAiServer", ScreenNames.Applications, TabNames.WslAndAi, ButtonNames.ToggleAiServer, "Turns a server that AI tools use on or off in their settings file. A copy of the file is saved first.", GuideEffect.Changes, Undo: "Click it again."),

        new("ProbeFirmware", ScreenNames.Hardware, TabNames.StorageAndSystem, ButtonNames.ProbeFirmware, "Reads what Windows shows only to administrators: drive wear and temperature, security chip, drive encryption, places the antivirus skips and restore points. Changes nothing.", Admin: GuideAdmin.Yes) { IsInHeader = true, Actions = [BrokerActionId.CollectPrivilegedHardwareProbe] },
        new("BackupDrivers", ScreenNames.Hardware, TabNames.Drivers, ButtonNames.BackupDrivers, "Saves a copy of all device drivers that did not come with Windows. Good before a new graphics driver or a big Windows update.", Admin: GuideAdmin.Yes) { IsInHeader = true, Actions = [BrokerActionId.ExportDriversBackup] },
        new("OpenDriverBackup", ScreenNames.Hardware, TabNames.Drivers, ButtonNames.OpenFolder, "Opens the folder with the saved drivers.")
    ];

    private static GuideEntry[] Care() =>
    [
        new("CleanSelected", ScreenNames.Cleanup, TabNames.CacheCleanup, ButtonNames.CleanSelected, "Deletes the ticked caches and old temporary files. Sign-ins, saved passwords, browsing history and documents are not touched.", GuideEffect.Deletes, GuideAdmin.Maybe, "Cannot be undone, but apps make these files again when they need them.") { IsInHeader = true },
        new("AlsoCleanWindows", ScreenNames.Cleanup, TabNames.CacheCleanup, SettingNames.AlsoCleanWindows, "Lets Clean Selected also delete old temporary files of Windows and replaced update files. Windows then asks for permission.", GuideEffect.Changes, Undo: "Turn the switch off."),
        new("LookInsideRecycleBin", ScreenNames.Cleanup, TabNames.CacheCleanup, ButtonNames.LookInside, "Opens the Recycle Bin."),
        new("EmptyRecycleBin", ScreenNames.Cleanup, TabNames.CacheCleanup, ButtonNames.EmptyRecycleBin, "Deletes everything in your Recycle Bin. It can hold your own documents and photos, so look inside first.", GuideEffect.Deletes, Undo: "Cannot be undone."),
        new("SearchBigFiles", ScreenNames.Cleanup, TabNames.BigFiles, ButtonNames.Search, "Lists the biggest files and folders of your account or a whole drive. Deletes nothing."),
        new("LookInsideFolder", ScreenNames.Cleanup, TabNames.BigFiles, ButtonNames.LookInside, "Lists what is big inside this folder."),
        new("OpenBigFolder", ScreenNames.Cleanup, TabNames.BigFiles, ButtonNames.OpenFolder, "Shows the file or folder in Explorer. You decide there whether to delete it."),
        new("CleanPath", ScreenNames.Cleanup, TabNames.PathAndEnvironment, ButtonNames.CleanPath, "Removes doubled and missing folders from your own PATH, the list where Windows looks for commands. The PATH of the whole PC is not touched.", GuideEffect.Changes, Undo: "Restore, on the same tab, brings the saved copy back."),
        new("RestorePath", ScreenNames.Cleanup, TabNames.PathAndEnvironment, ButtonNames.RestorePath, "Brings back your PATH as it was before the last cleaning.", GuideEffect.Changes, Undo: "Clean the PATH again."),
        new("RefreshPath", ScreenNames.Cleanup, TabNames.PathAndEnvironment, ButtonNames.RefreshPath, "Reads your PATH again."),
        new("VerifyFiles", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.VerifyFiles, "Looks for damaged Windows files. Repairs nothing. Takes 2 to 5 minutes.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.SfcVerifyOnly] },
        new("CheckHealth", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.CheckHealth, "Reads whether Windows already knows of damage to itself. Takes seconds and repairs nothing.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.DismCheckHealth] },
        new("ScanHealth", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.ScanHealth, "Searches the store of Windows parts for damage. Repairs nothing. Takes 2 to 5 minutes.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.DismScanHealth] },
        new("RunRepair", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.RunRepair, "Finds damaged Windows files and replaces them with good ones. Takes 5 to 15 minutes. If it cannot repair all, use Restore Image and then this again.", GuideEffect.Changes, GuideAdmin.Yes, "Not possible for single files. Create a restore point first if you want a way back.") { Actions = [BrokerActionId.SfcScanNow] },
        new("RestoreImage", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.RestoreImage, "Repairs the store of Windows parts with good copies from Windows Update. Takes 5 to 15 minutes.", GuideEffect.Changes, GuideAdmin.Yes, "Not possible for single files. Create a restore point first if you want a way back.") { Actions = [BrokerActionId.DismRestoreHealth] },
        new("CleanStore", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.CleanStore, "Deletes Windows parts that newer updates have replaced. Takes 2 to 6 minutes.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. Windows no longer needs these files.") { Actions = [BrokerActionId.DismStartComponentCleanup] },
        new("CleanTemp", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.CleanTemp, "Deletes old temporary files of Windows, old crash reports, and downloads that Windows shares with other PCs.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. Windows makes such files again when it needs them.") { Actions = [BrokerActionId.CleanupWindowsTempAndDeliveryOpt] },
        new("RemoveOldWindows", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.RemoveOldWindows, "Deletes the previous Windows that was kept after a big update, through Windows' own Disk Cleanup. Often frees 10 to 30 GB.", GuideEffect.Deletes, GuideAdmin.Yes, "Cannot be undone. You can no longer go back to the previous Windows.") { Actions = [BrokerActionId.RemovePreviousWindows] },
        new("OptimizeDrive", ScreenNames.Cleanup, TabNames.SystemRepair, ButtonNames.OptimizeDrive, "Runs the drive care that Windows also does by itself. No file is removed.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Files stay as they are.") { Actions = [BrokerActionId.OptimizeSystemDrive] },

        new("CreateRestorePoint", ScreenNames.Recovery, TabNames.RestorePoints, ButtonNames.CreateRestorePoint, "Saves the state of Windows and its settings, so that you can go back. Your own files are not part of it.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Windows deletes old restore points by itself.") { Actions = [BrokerActionId.CreateRestorePoint] },
        new("SaveListOfThisPc", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.SaveListOfThisPc, "Remembers which apps are installed now."),
        new("SaveListToFile", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.SaveToFile, "Saves the list as a file, to take it to another PC."),
        new("OpenListFile", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.OpenFile, "Opens a list from another PC and shows which apps are missing here."),
        new("CompareWithLatestList", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.CompareWithLatestList, "Compares this PC with the newest list."),
        new("CompareList", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.CompareList, "Compares this PC with the list beside the button."),
        new("DeleteList", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.DeleteList, "Deletes a saved list. Apps are not touched.", GuideEffect.Deletes, Undo: "Cannot be undone. Save a new list instead."),
        new("InstallTickedApps", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.InstallTickedApps, "Installs the ticked apps that are missing here, in their newest version.", GuideEffect.Changes, GuideAdmin.Maybe, "Uninstall the app under Applications → Installed."),
        new("InstallOne", ScreenNames.Recovery, TabNames.SetupLists, ButtonNames.InstallOne, "Installs this one missing app.", GuideEffect.Changes, GuideAdmin.Maybe, "Uninstall the app under Applications → Installed.")
    ];
}
