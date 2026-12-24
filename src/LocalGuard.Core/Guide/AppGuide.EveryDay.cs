using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

// The side menu, Home, Updates and Security
public static partial class AppGuide
{
    private static GuideEntry[] EveryDay() =>
    [
        new("ScanPc", ScreenNames.SideMenu, null, ButtonNames.ScanPc, "Checks everything again. It installs and changes nothing, and does not look for updates online."),
        new("QuickLocalCheck", ScreenNames.SideMenu, null, ButtonNames.QuickLocalCheck, "The same as Scan PC. Nothing is asked online.") { IsInMenu = true },
        new("CheckAllOnline", ScreenNames.SideMenu, null, ButtonNames.CheckAllOnline, "Checks everything and also asks each package manager online for newer versions. It installs nothing.") { IsInMenu = true },
        new("UpdateLocalGuardFromTop", ScreenNames.SideMenu, null, ButtonNames.UpdateNow, "Appears at the top when a newer LocalGuard exists. Installs it and opens LocalGuard again.", GuideEffect.Changes, GuideAdmin.Yes, "Older versions stay available on the GitHub page of LocalGuard."),
        new("SearchEverything", ScreenNames.SideMenu, null, ButtonNames.SearchEverything, "Finds a page or an action by its name. Ctrl+K opens it too."),
        new("UpdatesTile", ScreenNames.Home, null, ScreenNames.Updates, "Shows how many updates wait. A click opens Updates."),
        new("SecurityTile", ScreenNames.Home, null, ScreenNames.Security, "Shows how many protection checks are fine. A click opens Security."),
        new("SafeCacheTile", ScreenNames.Home, null, ButtonNames.SafeCacheTile, "Shows how much space can be freed. A click opens Cleanup & Repair."),
        new("SystemTile", ScreenNames.Home, null, ButtonNames.SystemTile, "Shows the state of Windows, such as a waiting restart. A click opens Recovery."),
        new("SeeEveryCheck", ScreenNames.Home, null, ButtonNames.SeeEveryCheck, "Opens the list of all checks, with what was found and what could not be checked."),

        new("CheckForUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.CheckForUpdates, "Asks each package manager online for newer versions. It installs nothing."),
        new("CheckAgain", ScreenNames.Updates, TabNames.Available, ButtonNames.CheckAgain, "Looks online for newer versions once more."),
        new("CheckOnlineForUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.CheckOnlineForUpdates, "Looks online for newer versions.") { IsInMenu = true },
        new("UpdateSelected", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateSelected, "Installs every ticked update and then compares the installed version with the expected one. If one needs permission, a restore point is made first.", GuideEffect.Changes, GuideAdmin.Maybe, "Recovery → Rollback History puts the old version back where the source allows it.") { IsInHeader = true },
        new("InstallWindowsUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.InstallWindowsUpdates, "Installs the waiting updates of Windows itself.", GuideEffect.Changes, GuideAdmin.Yes, "Windows Settings → Windows Update → Update history → Uninstall updates.") { Actions = [BrokerActionId.WindowsUpdateInstall], IsInMenu = true },
        new("UpdateWslKernel", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateWslKernel, "Updates the part of Windows that runs Linux systems.", GuideEffect.Changes, GuideAdmin.Yes, "A restore point from before the update brings the old version back.") { Actions = [BrokerActionId.WslUpdate], IsInMenu = true },
        new("SelectAllUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.SelectAll, "Ticks every update that is ready."),
        new("SelectNoUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.SelectNone, "Removes all ticks."),
        new("CloseOpenApps", ScreenNames.Updates, TabNames.Available, ButtonNames.CloseOpenApps, "Asks open apps to close before their update, like pressing X, and opens them again afterwards. It never closes an app by force.", GuideEffect.Changes, Undo: "Remove the tick."),
        new("GoBackWhenBroken", ScreenNames.Updates, TabNames.Available, ButtonNames.GoBackWhenBroken, "Puts the old version back by itself, but only when there is proof that the updated app no longer starts.", GuideEffect.Changes, Undo: "Remove the tick."),
        new("OpenToTest", ScreenNames.Updates, TabNames.Available, ButtonNames.OpenToTest, "Opens each updated app for some seconds to see whether it still starts.", GuideEffect.Changes, Undo: "Remove the tick."),
        new("ShowWhatsNew", ScreenNames.Updates, TabNames.Available, ButtonNames.ShowWhatsNew, "Shows the maker's notes about the new version. Select the update first."),
        new("OpenMakersPage", ScreenNames.Updates, TabNames.Available, ButtonNames.OpenMakersPage, "Opens the maker's page about the new version in the browser."),
        new("OpenPackagePage", ScreenNames.Updates, TabNames.Available, ButtonNames.WebPage, "Opens the web page of the package in the browser."),
        new("AllowRetrying", ScreenNames.Updates, TabNames.Available, ButtonNames.AllowRetrying, "An update that failed several times is held back. This puts it back among the ready ones.", GuideEffect.Changes, Undo: "Use Skip Version to hold it back again."),
        new("UpdateThisPackage", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateThisPackage, "Installs only the selected update, also when it is held back.", GuideEffect.Changes, GuideAdmin.Maybe, "Recovery → Rollback History puts the old version back where the source allows it. For a driver: Device Manager → the device → Properties → Driver → Roll Back Driver.") { Actions = [BrokerActionId.WindowsDriverInstall] },
        new("SkipVersion", ScreenNames.Updates, TabNames.Available, ButtonNames.SkipVersion, "Leaves out this one version. The next one is offered again.", GuideEffect.Changes, Undo: "Updates → Rules → Remove Skip."),
        new("PinFromUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.Pin, "Keeps the app at its version. It then also gets no security fixes.", GuideEffect.Changes, Undo: "Updates → Rules → Unpin."),
        new("ExcludeFromUpdates", ScreenNames.Updates, TabNames.Available, ButtonNames.Exclude, "LocalGuard never updates this app again. It then also gets no security fixes.", GuideEffect.Changes, Undo: "Settings → Remove, beside the app."),
        new("UpdateFromMaker", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateFromMaker, "Under Newer at the Maker. Downloads the installer from the maker, checks its signature and content, and opens it. Follow its window.", GuideEffect.Changes, GuideAdmin.Maybe, "LocalGuard cannot undo this. The maker may still offer the older version."),
        new("OpenMakerPage", ScreenNames.Updates, TabNames.Available, ButtonNames.MakersPage, "Under Newer at the Maker. Opens the maker's page in the browser."),

        new("DryRun", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.DryRun, "Shows what a run would update, hold back and skip. It changes nothing."),
        new("RunPipeline", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.RunPipeline, "Does it all in one go: looks for updates, plans them, makes a restore point, installs them and checks the result.", GuideEffect.Changes, GuideAdmin.Maybe, "Recovery → Rollback History puts old versions back where the source allows it. The restore point is a second way."),
        new("PipelineRestorePoint", ScreenNames.Updates, TabNames.Pipeline, SettingNames.RestorePointFirst, "Makes a Windows restore point before the run.", GuideEffect.Changes, Undo: "Turn the switch off."),
        new("PipelineClean", ScreenNames.Updates, TabNames.Pipeline, SettingNames.CleanAfterUpdates, "Empties the ticked caches after the run.", GuideEffect.Changes, Undo: "Turn the switch off. Emptied caches fill again by themselves."),
        new("PipelineAllManagers", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.SelectAllManagers, "Ticks all package managers for the run."),
        new("PipelineNoFilter", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.ClearFilter, "Removes the limit to certain package managers."),
        new("PipelinePlan", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.PlanPreview, "Shows the plan of the run."),
        new("PipelineVerification", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.VerificationAndRollback, "Shows whether each update really arrived, with a button to go back."),
        new("PipelineLogs", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.PipelineLogs, "Shows what the run did, line by line."),
        new("PipelineRollBack", ScreenNames.Updates, TabNames.Pipeline, ButtonNames.RollBack, "Puts the old version of an updated app back.", GuideEffect.Changes, GuideAdmin.Maybe, "Update the app again."),

        new("RemoveSkip", ScreenNames.Updates, TabNames.Rules, ButtonNames.RemoveSkip, "Offers a skipped version again.", GuideEffect.Changes, Undo: "Skip the version again under Updates → Available."),
        new("UnpinFromRules", ScreenNames.Updates, TabNames.Rules, ButtonNames.Unpin, "The app gets updates again.", GuideEffect.Changes, Undo: "Pin the app again."),
        new("EditExclusions", ScreenNames.Updates, TabNames.Rules, ButtonNames.EditRulesInSettings, "Opens the list of excluded apps in Settings."),

        new("MalwareScan", ScreenNames.Security, TabNames.Posture, ButtonNames.MalwareScan, "Microsoft Defender searches the usual places for malware. LocalGuard itself never searches files for malware.", Admin: GuideAdmin.Yes) { IsInHeader = true, Actions = [BrokerActionId.DefenderQuickScan] },
        new("UpdateDefender", ScreenNames.Security, TabNames.Posture, ButtonNames.UpdateDefender, "Downloads the newest list of known malware for Microsoft Defender.", GuideEffect.Changes, GuideAdmin.Yes, "Not needed. Newer lists replace older ones all the time.") { IsInHeader = true, Actions = [BrokerActionId.DefenderUpdateSignatures] },
        new("CheckWithAdmin", ScreenNames.Security, TabNames.Posture, ButtonNames.CheckWithAdmin, "Appears on a check that Windows shows only to administrators. Reads the missing values and changes nothing.", Admin: GuideAdmin.Yes),
        new("FixThisSetting", ScreenNames.Security, TabNames.Posture, ButtonNames.FixThisSetting, "Appears on a check with a problem that LocalGuard can solve. Changes this one Windows setting to its safe value.", GuideEffect.Changes, GuideAdmin.Yes, "Undo This Change, on the same check, where LocalGuard remembers the old value. Otherwise the Windows settings.")
        {
            Actions = [BrokerActionId.EnableDefenderPuaProtection, BrokerActionId.EnableFirewallAllProfiles, BrokerActionId.EnableLsaRunAsPpl, BrokerActionId.DisableSmbV1]
        },
        new("UndoThisChange", ScreenNames.Security, TabNames.Posture, ButtonNames.UndoThisChange, "Puts a setting back to what it was before LocalGuard changed it.", GuideEffect.Changes, GuideAdmin.Yes, "Fix This Setting, on the same check."),
        new("UpdateSecurityList", ScreenNames.Security, TabNames.Vulnerabilities, ButtonNames.UpdateSecurityList, "Downloads today's list of known security holes and compares it with your apps on this PC. No app name leaves the PC."),
        new("CheckPackagesOnline", ScreenNames.Security, TabNames.Vulnerabilities, ButtonNames.CheckPackagesOnline, "Sends the names and versions of developer packages to osv.dev and shows the known holes. Other apps are not sent."),
        new("EnableAuditRules", ScreenNames.Security, TabNames.ExploitProtection, ButtonNames.EnableAuditRules, "Turns on eight attack rules of Defender that only write down risky behavior and block nothing.", GuideEffect.Changes, GuideAdmin.Yes, "They only write to the event log, so there is nothing to repair. An administrator can turn them off in the Defender rules.") { Actions = [BrokerActionId.EnableCoreDefenderAsrAudit] },
        new("TurnOnProtection", ScreenNames.Security, TabNames.ExploitProtection, ButtonNames.TurnOn, "Turns on one extra protection. The text beside it says what may stop working.", GuideEffect.Changes, GuideAdmin.Yes, "Undo, beside the same protection, puts the old value back.") { Actions = [BrokerActionId.ProtectionTurnOn] },
        new("UndoProtection", ScreenNames.Security, TabNames.ExploitProtection, ButtonNames.Undo, "Puts one extra protection back to what it was before.", GuideEffect.Changes, GuideAdmin.Yes, "Turn On, beside the same protection.") { Actions = [BrokerActionId.ProtectionUndo] }
    ];
}
