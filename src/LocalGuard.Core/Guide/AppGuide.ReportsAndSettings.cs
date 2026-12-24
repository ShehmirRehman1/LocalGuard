namespace LocalGuard.Core.Guide;

// Activity and Settings
public static partial class AppGuide
{
    private const string TurnItBack = "Change it back at the same place.";

    private static GuideEntry[] ReportsAndSettings() =>
    [
        new("CopyReport", ScreenNames.Activity, TabNames.Reports, ButtonNames.CopyReport, "Copies a short report with this guide, to paste into an AI chat. LocalGuard itself sends nothing."),
        new("SaveWebPage", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveWebPage, "Saves a web page that shows what needs attention and where to click, and opens it."),
        new("SavePdf", ScreenNames.Activity, TabNames.Reports, ButtonNames.SavePdf, "Saves a report to print or to send, and opens it."),
        new("SaveText", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveText, "Saves a report as plain text, and opens it."),
        new("SaveMarkdown", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveMarkdown, "Saves a report as Markdown text."),
        new("SaveAppsTable", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveAppsTable, "Saves the list of installed apps as a table."),
        new("SaveShortForAi", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveShortForAi, "Saves the short report for an AI as a file."),
        new("SaveEverythingForAi", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveEverythingForAi, "Saves everything LocalGuard knows from the last scan, with this guide, as one file for an AI or another program."),
        new("SaveForSupport", ScreenNames.Activity, TabNames.Reports, ButtonNames.SaveForSupport, "Saves reports and the newest log lines in one file, to report a problem with LocalGuard."),
        new("SavedReports", ScreenNames.Activity, TabNames.Reports, ButtonNames.SavedReports, "Opens the folder with the saved reports."),
        new("AllActions", ScreenNames.Activity, TabNames.DoneByLocalGuard, ButtonNames.ShowAll, "Also lists scans and saved reports, not only what changed something on this PC."),
        new("OnlyChanges", ScreenNames.Activity, TabNames.DoneByLocalGuard, ButtonNames.OnlyChanges, "Lists only what changed something on this PC."),
        new("ContactedServers", ScreenNames.Activity, TabNames.Checks, ButtonNames.ContactedServers, "Shows which servers on the internet LocalGuard asked during the last scan."),
        new("NeverChecked", ScreenNames.Activity, TabNames.Checks, ButtonNames.NeverChecked, "Says what LocalGuard does not look at."),
        new("ReadLogAgain", ScreenNames.Activity, TabNames.Log, ButtonNames.ReadLogAgain, "Reads the newest lines of the log."),
        new("OnlyProblems", ScreenNames.Activity, TabNames.Log, ButtonNames.OnlyProblems, "Hides all lines that are neither a warning nor an error."),
        new("LogFolder", ScreenNames.Activity, TabNames.Log, ButtonNames.LogFolder, "Opens the folder with the log files."),

        new("WhatToUpdate", ScreenNames.Settings, null, SettingNames.WhatToUpdate, "All updates, or only security fixes: Windows, browsers, security tools and apps with known holes.", GuideEffect.Changes, Undo: TurnItBack),
        new("WaitForNewVersions", ScreenNames.Settings, null, SettingNames.WaitForNewVersions, "Holds back versions that are only days old, because broken or tampered ones are often found within days. Updates for Windows, browsers and known holes never wait.", GuideEffect.Changes, Undo: TurnItBack),
        new("PreviewVersions", ScreenNames.Settings, null, SettingNames.PreviewVersions, "Also offers unfinished versions, which break more often.", GuideEffect.Changes, Undo: TurnItBack),
        new("ScansOnline", ScreenNames.Settings, null, SettingNames.ScansOnline, "Every scan also asks on the internet for new versions and known holes. It takes longer.", GuideEffect.Changes, Undo: TurnItBack),
        new("KeepInTray", ScreenNames.Settings, null, SettingNames.KeepInTray, "Closing the window keeps LocalGuard running next to the clock.", GuideEffect.Changes, Undo: TurnItBack),
        new("CheckInBackground", ScreenNames.Settings, null, SettingNames.RefreshInTray, "How often LocalGuard looks online by itself while it runs.", GuideEffect.Changes, Undo: TurnItBack),
        new("HideMyName", ScreenNames.Settings, null, SettingNames.Anonymize, "Hides PC name, user name and network addresses in reports.", GuideEffect.Changes, Undo: TurnItBack),
        new("ShowDetails", ScreenNames.Settings, null, SettingNames.ExpandDetails, "Pages also show hole numbers, registry values and file paths.", GuideEffect.Changes, Undo: TurnItBack),
        new("ScansKept", ScreenNames.Settings, null, SettingNames.ScansKept, "How many old scans stay on this PC. Older ones are deleted with the next scan.", GuideEffect.Changes, Undo: "Change the number back. Scans that are already deleted cannot come back."),

        new("CheckForLocalGuard", ScreenNames.Settings, TabNames.AboutLocalGuard, ButtonNames.CheckForUpdates, "Asks GitHub whether a newer LocalGuard exists."),
        new("UpdateLocalGuard", ScreenNames.Settings, TabNames.AboutLocalGuard, ButtonNames.UpdateNow, "Appears when a newer LocalGuard exists. Downloads it, checks it, installs it and opens it again.", GuideEffect.Changes, GuideAdmin.Yes, "Older versions stay available on the GitHub page of LocalGuard."),
        new("CheckOwnUpdates", ScreenNames.Settings, TabNames.AboutLocalGuard, SettingNames.CheckOwnUpdates, "Online scans also ask GitHub for a newer LocalGuard.", GuideEffect.Changes, Undo: TurnItBack),
        new("VersionsOfLocalGuard", ScreenNames.Settings, TabNames.AboutLocalGuard, ButtonNames.WhatIsNewInLocalGuard, "Opens the page about all versions in the browser."),
        new("MyData", ScreenNames.Settings, TabNames.AboutLocalGuard, ButtonNames.MyData, "Opens the folder where LocalGuard keeps its data."),
        new("ActivateLicense", ScreenNames.Settings, TabNames.License, ButtonNames.ActivateLicense, "Checks a license key on this PC, without internet.", GuideEffect.Changes, Undo: "Remove Key, at the same place."),
        new("RemoveLicense", ScreenNames.Settings, TabNames.License, ButtonNames.RemoveLicense, "Removes the license key from this PC.", GuideEffect.Changes, Undo: "Type the key again.")
    ];
}
