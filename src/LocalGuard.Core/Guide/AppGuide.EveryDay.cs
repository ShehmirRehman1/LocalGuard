using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

// The side menu, Home, Updates and Security
public static partial class AppGuide
{
    private const string OldVersion = "Updates → Installed lately puts the old version back where its source allows it.";
    private const string TurnOff = "Turn the switch off.";

    private static GuideEntry[] EveryDay() =>
    [
        new("SearchEverything", ScreenNames.SideMenu, null, ButtonNames.SearchEverything, "Finds a problem, a page or a button by its name. Ctrl+K opens it too."),
        new("ScanPc", ScreenNames.Home, null, ButtonNames.ScanPc, "Checks everything again. It installs and changes nothing, and does not look for updates online."),
        new("FixAll", ScreenNames.Home, null, ButtonNames.FixAll, "Appears when LocalGuard can solve two or more problems itself. Lists them first, then turns on protections and installs updates with one permission.", GuideEffect.Changes, GuideAdmin.Yes, "A protection has Undo on its page. " + OldVersion),
        new("RestartPc", ScreenNames.Home, null, ButtonNames.RestartPc, "Appears when Windows waits for a restart. Asks first, then restarts the PC. Save your open work before.", GuideEffect.Changes, Undo: "Nothing to undo."),
        new("UpdateLocalGuardFromTop", ScreenNames.Home, null, ButtonNames.UpdateNow, "Appears when a newer LocalGuard exists. Installs it and opens LocalGuard again.", GuideEffect.Changes, GuideAdmin.Yes, "Older versions stay available on the GitHub page of LocalGuard."),
        new("OpenInWindows", ScreenNames.Home, null, ButtonNames.OpenInWindows, "Appears when only Windows itself can change something. Opens the right page of Windows, and the page in LocalGuard says what to click there."),
        new("SeeEveryCheck", ScreenNames.Home, null, ButtonNames.SeeEveryCheck, "Opens the list of all checks, with what was found and what could not be checked."),

        new("LookForUpdates", ScreenNames.Updates, null, ButtonNames.LookForUpdates, "Asks each package manager online for newer versions. It installs nothing."),
        new("LookAgain", ScreenNames.Updates, null, ButtonNames.LookAgain, "Looks online for newer versions once more. It installs nothing."),
        new("UpdateAll", ScreenNames.Updates, null, ButtonNames.UpdateAll, "Installs every update that is ready and then checks that each new version arrived. What is held back stays as it is.", GuideEffect.Changes, GuideAdmin.Maybe, OldVersion),
        new("UpdateThis", ScreenNames.Updates, TabNames.Apps, ButtonNames.Update, "Beside each update and on its own page. Installs only this one, also when it is held back.", GuideEffect.Changes, GuideAdmin.Maybe, OldVersion),
        new("SelectUpdates", ScreenNames.Updates, TabNames.Apps, ButtonNames.Select, "Shows a tick box beside each update of this list."),
        new("UpdateSelected", ScreenNames.Updates, TabNames.Apps, ButtonNames.UpdateSelected, "Appears after Select. Installs only the ticked updates.", GuideEffect.Changes, GuideAdmin.Maybe, OldVersion),
        new("UpdateThisApp", ScreenNames.Updates, TabNames.Apps, ButtonNames.UpdateThisApp, "On the page of one update. As usual, skip only this version, stay at the version that is here, or never. An app that stays or never updates gets no security fixes either.", GuideEffect.Changes, Undo: "Choose As usual, or Allow under Updates → Apps with a rule."),
        new("ShowWhatsNew", ScreenNames.Updates, TabNames.Apps, ButtonNames.ShowWhatsNew, "On the page of one update. Shows the maker's notes about the new version."),
        new("OpenMakersPage", ScreenNames.Updates, TabNames.Apps, ButtonNames.OpenMakersPage, "Under What is new. Opens the maker's page about the new version in the browser."),
        new("OpenPackagePage", ScreenNames.Updates, TabNames.Apps, ButtonNames.WebPage, "On the page of one update. Opens the web page of the app in the browser."),
        new("UpdateDriver", ScreenNames.Updates, TabNames.DriverUpdates, ButtonNames.Update, "Installs one driver from Windows Update. LocalGuard never does this by itself, because a working driver rarely needs a new one.", GuideEffect.Changes, GuideAdmin.Yes, "Device Manager → the device → Properties → Driver → Roll Back Driver, or the restore point.") { Actions = [BrokerActionId.WindowsDriverInstall] },
        new("InstallWindowsUpdates", ScreenNames.Updates, TabNames.Windows, ButtonNames.InstallWindowsUpdates, "Installs the waiting updates of Windows itself.", GuideEffect.Changes, GuideAdmin.Yes, "Windows Settings → Windows Update → Update history → Uninstall updates.") { Actions = [BrokerActionId.WindowsUpdateInstall] },
        new("UpdateWslKernel", ScreenNames.Updates, TabNames.Windows, ButtonNames.UpdateWslKernel, "Appears when a Linux system is on this PC. Updates the part of Windows that runs it.", GuideEffect.Changes, GuideAdmin.Yes, "A restore point from before the update brings the old version back.") { Actions = [BrokerActionId.WslUpdate] },
        new("TryAgain", ScreenNames.Updates, TabNames.NeedYou, ButtonNames.TryAgain, "An update that failed three times is held back. This tries it once more.", GuideEffect.Changes, GuideAdmin.Maybe, OldVersion),
        new("UpdateFromMaker", ScreenNames.Updates, TabNames.NeedYou, ButtonNames.UpdateFromMaker, "Downloads the installer from the app's maker, checks its signature and content, and opens it. Follow its window. A click on the name opens the maker's page instead.", GuideEffect.Changes, GuideAdmin.Maybe, "LocalGuard cannot undo this. The maker may still offer the older version."),
        new("ScanByItself", ScreenNames.Updates, TabNames.Automatic, SettingNames.ScanByItself, "LocalGuard checks the PC at a fixed time and saves a report. It installs nothing. Click Save afterwards.", GuideEffect.Changes, GuideAdmin.Yes, "Turn the switch off and click Save.") { Actions = [BrokerActionId.ScheduleScanTask, BrokerActionId.RemoveScheduledScanTask] },
        new("UpdateByItself", ScreenNames.Updates, TabNames.Automatic, SettingNames.UpdateByItself, "LocalGuard installs updates at a fixed time, by your rules. On battery they wait. Click Save afterwards.", GuideEffect.Changes, GuideAdmin.Yes, "Turn the switch off and click Save.") { Actions = [BrokerActionId.ScheduleUnattendedUpdateTask, BrokerActionId.RemoveAutoUpdateTask] },
        new("PlannedDay", ScreenNames.Updates, TabNames.Automatic, SettingNames.PlannedDay, "Every day, or one day of the week. Click Save afterwards."),
        new("PlannedTime", ScreenNames.Updates, TabNames.Automatic, SettingNames.PlannedTime, "At what time it starts. Click Save afterwards."),
        new("SavePlan", ScreenNames.Updates, TabNames.Automatic, ButtonNames.SavePlan, "Appears after a change. Writes the plan into the task list of Windows.", GuideEffect.Changes, GuideAdmin.Yes, "Change it back and save again."),
        new("RestorePointFirst", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.RestorePointFirst, "Makes a Windows restore point before updates that need permission.", GuideEffect.Changes, Undo: TurnOff),
        new("CloseOpenApps", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.CloseOpenApps, "Asks open apps to close before their update, like pressing X, and opens them again afterwards. It never closes an app by force.", GuideEffect.Changes, Undo: TurnOff),
        new("GoBackWhenBroken", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.GoBackWhenBroken, "Puts the old version back by itself, but only when there is proof that the updated app no longer starts.", GuideEffect.Changes, Undo: TurnOff),
        new("OpenToTest", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.OpenToTest, "Opens each updated app for some seconds to see whether it still starts.", GuideEffect.Changes, Undo: TurnOff),
        new("CleanAfterUpdates", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.CleanAfterUpdates, "Empties the ticked caches after updates.", GuideEffect.Changes, Undo: "Turn the switch off. Emptied caches fill again by themselves."),
        new("ScheduleOnline", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.ScheduleOnline, "A planned scan also looks online for newer versions.", GuideEffect.Changes, Undo: TurnOff),
        new("ScheduleAlert", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.ScheduleAlert, "Shows a Windows message when a planned run finds something.", GuideEffect.Changes, Undo: TurnOff),
        new("MeteredInternet", ScreenNames.Updates, TabNames.UpdateOptions, SettingNames.MeteredInternet, "Lets planned updates also run on an internet connection with a data limit.", GuideEffect.Changes, Undo: TurnOff),
        new("TestAlert", ScreenNames.Updates, TabNames.UpdateOptions, ButtonNames.TestAlert, "Shows a sample message, to see whether Windows lets LocalGuard show messages."),
        new("AllowUpdates", ScreenNames.Updates, TabNames.Rules, ButtonNames.AllowUpdates, "Removes the rule. The app gets its updates as usual again.", GuideEffect.Changes, Undo: "Choose the rule again on the app's page."),
        new("AddRule", ScreenNames.Updates, TabNames.Rules, ButtonNames.AddRule, "Opens the installed apps. The page of each app has the choice."),
        new("GoBack", ScreenNames.Updates, TabNames.InstalledLately, ButtonNames.GoBack, "On the page of an updated app. Puts its old version back. The old version misses the security fixes of the new one.", GuideEffect.Changes, GuideAdmin.Maybe, "Update the app again."),

        new("MalwareScan", ScreenNames.Security, TabNames.Antivirus, ButtonNames.MalwareScan, "Microsoft Defender searches the usual places for malware. LocalGuard itself never searches files for malware.", Admin: GuideAdmin.Yes) { Actions = [BrokerActionId.DefenderQuickScan] },
        new("UpdateDefender", ScreenNames.Security, TabNames.Antivirus, ButtonNames.UpdateDefender, "Downloads the newest list of known malware for Microsoft Defender.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Newer lists replace older ones all the time.") { Actions = [BrokerActionId.DefenderUpdateSignatures] },
        new("CheckWithAdmin", ScreenNames.Security, TabNames.WindowsProtection, ButtonNames.ProbeFirmware, "Appears when Windows shows some settings only to administrators. Reads them and changes nothing.", Admin: GuideAdmin.Yes),
        new("TurnOnSetting", ScreenNames.Security, TabNames.WindowsProtection, ButtonNames.TurnOn, "Appears beside a setting that LocalGuard can make safe. Changes this one Windows setting.", GuideEffect.Changes, GuideAdmin.Yes, "Switch it off again in Windows Security.")
        {
            Actions = [BrokerActionId.EnableDefenderPuaProtection, BrokerActionId.EnableFirewallAllProfiles, BrokerActionId.EnableLsaRunAsPpl]
        },
        new("TurnOffSetting", ScreenNames.Security, TabNames.WindowsProtection, ButtonNames.TurnOff, "Appears beside an old Windows part that attackers use, such as old file sharing. Turns this one part off.", GuideEffect.Changes, GuideAdmin.Yes, "Turn the part on again under Windows features.") { Actions = [BrokerActionId.DisableSmbV1] },
        new("UndoSetting", ScreenNames.Security, TabNames.WindowsProtection, ButtonNames.Undo, "Puts a setting back to what it was before LocalGuard changed it.", GuideEffect.Changes, GuideAdmin.Yes, "Click Turn On beside the same setting."),
        new("TurnOnProtection", ScreenNames.Security, TabNames.ExtraProtection, ButtonNames.TurnOn, "Turns on one extra protection. Its page says what may stop working.", GuideEffect.Changes, GuideAdmin.Yes, "Click Undo beside the same protection.") { Actions = [BrokerActionId.ProtectionTurnOn] },
        new("UndoProtection", ScreenNames.Security, TabNames.ExtraProtection, ButtonNames.Undo, "Puts one extra protection back to what it was before.", GuideEffect.Changes, GuideAdmin.Yes, "Click Turn On beside the same protection.") { Actions = [BrokerActionId.ProtectionUndo] },
        new("EnableAuditRules", ScreenNames.Security, TabNames.ExtraProtection, ButtonNames.EnableAuditRules, "Turns on eight attack rules of Defender that only write down risky behavior and block nothing.", GuideEffect.Changes, GuideAdmin.Yes, "They only write to the event log, so there is nothing to repair. An administrator can turn them off in the Defender rules.") { Actions = [BrokerActionId.EnableCoreDefenderAsrAudit] },
        new("UpdateSecurityList", ScreenNames.Security, TabNames.KnownHoles, ButtonNames.UpdateSecurityList, "Downloads today's list of known security holes and compares it with your apps on this PC. No app name leaves the PC."),
        new("CheckPackagesOnline", ScreenNames.Security, TabNames.KnownHoles, ButtonNames.CheckPackagesOnline, "Sends the names and versions of developer packages to osv.dev and shows the known holes. Other apps are not sent."),
        new("ShowStartFolder", ScreenNames.Security, TabNames.StartsWithWindows, ButtonNames.OpenInstallFolder, "On the page of one program. Shows its folder in Explorer.")
    ];
}
