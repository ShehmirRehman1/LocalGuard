namespace LocalGuard.Core.Guide;

// Activity and Settings
public static partial class AppGuide
{
    private const string TurnItBack = "Change it back at the same place.";

    private static GuideEntry[] ReportsAndSettings() =>
    [
        new("CopyAiBrief", ScreenNames.Activity, TabNames.Changes, ButtonNames.CopyAiBrief, "Copies a short report with this guide, to paste into an AI chat. Nothing is sent by LocalGuard itself.") { IsInHeader = true },
        new("ExportHtml", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportHtml, "Saves a web page that shows what needs attention and where to click, and opens it.") { IsInHeader = true },
        new("ExportHtmlReport", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportHtmlReport, "The same web page.") { IsInHeader = true, IsInMenu = true },
        new("ExportAiBrief", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportAiBrief, "Saves the short report for an AI as a file.") { IsInHeader = true, IsInMenu = true },
        new("ExportJson", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportJson, "Saves everything LocalGuard knows from the last scan, with this guide, as one file for an AI or another program.") { IsInHeader = true, IsInMenu = true },
        new("ExportPdf", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportPdf, "Saves a report to print or to send.") { IsInHeader = true, IsInMenu = true },
        new("ExportMarkdown", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportMarkdown, "Saves a report as Markdown text.") { IsInHeader = true, IsInMenu = true },
        new("ExportPlainText", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportPlainText, "Saves a report as plain text.") { IsInHeader = true, IsInMenu = true },
        new("ExportCsv", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportCsv, "Saves the list of installed apps as a table.") { IsInHeader = true, IsInMenu = true },
        new("ExportSetupList", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportSetupList, "Saves the installed apps as a setup list for another PC.") { IsInHeader = true, IsInMenu = true },
        new("ExportSupportBundle", ScreenNames.Activity, TabNames.Changes, ButtonNames.ExportSupportBundle, "Saves reports and the newest log lines in one file, to report a problem with LocalGuard.") { IsInHeader = true, IsInMenu = true },
        new("OpenReportsFolder", ScreenNames.Activity, TabNames.Changes, ButtonNames.OpenFolder, "Opens the folder with the saved reports."),
        new("CompareScans", ScreenNames.Activity, TabNames.ScanHistory, ButtonNames.CompareWithLatestScan, "Shows what is different between an old scan and the newest."),
        new("ReadLogAgain", ScreenNames.Activity, TabNames.Log, ButtonNames.ReadLogAgain, "Reads the newest lines of the log."),
        new("OnlyProblems", ScreenNames.Activity, TabNames.Log, ButtonNames.OnlyProblems, "Hides all lines that are neither a warning nor an error."),
        new("OpenLogFolder", ScreenNames.Activity, TabNames.Log, ButtonNames.OpenFolder, "Opens the folder with the log files."),

        new("WhatToUpdate", ScreenNames.Settings, null, SettingNames.WhatToUpdate, "All updates, or only security fixes: Windows, browsers, security tools and apps with known holes.", GuideEffect.Changes, Undo: TurnItBack),
        new("PreviewVersions", ScreenNames.Settings, null, SettingNames.PreviewVersions, "Also offers unfinished versions, which break more often.", GuideEffect.Changes, Undo: TurnItBack),
        new("WaitForNewVersions", ScreenNames.Settings, null, SettingNames.WaitForNewVersions, "Holds back versions that are only days old, because broken or tampered ones are often found within days. Updates for Windows, browsers and known holes never wait.", GuideEffect.Changes, Undo: TurnItBack),
        new("MeteredInternet", ScreenNames.Settings, null, SettingNames.MeteredInternet, "Lets scheduled updates also run on an internet connection with a data limit.", GuideEffect.Changes, Undo: TurnItBack),
        new("ScansKept", ScreenNames.Settings, null, SettingNames.ScansKept, "How many old scans stay on this PC. Older ones are deleted.", GuideEffect.Changes, Undo: "Change the number back. Scans that are already deleted cannot come back."),
        new("KeepInTray", ScreenNames.Settings, null, SettingNames.KeepInTray, "Closing the window keeps LocalGuard running next to the clock.", GuideEffect.Changes, Undo: TurnItBack),
        new("Anonymize", ScreenNames.Settings, null, SettingNames.Anonymize, "Hides PC name, user name and network addresses in reports.", GuideEffect.Changes, Undo: TurnItBack),
        new("ExpandDetails", ScreenNames.Settings, null, SettingNames.ExpandDetails, "Shows technical details without a click.", GuideEffect.Changes, Undo: TurnItBack),
        new("RefreshInTray", ScreenNames.Settings, null, SettingNames.RefreshInTray, "How often LocalGuard checks by itself while it runs next to the clock.", GuideEffect.Changes, Undo: TurnItBack),
        new("ManageScheduledTasks", ScreenNames.Settings, null, ButtonNames.ManageScheduledTasks, "Opens Recovery → Restore & Schedule, where scans and updates get a fixed time."),
        new("ViewAllRules", ScreenNames.Settings, null, ButtonNames.ViewAllRules, "Opens Updates → Rules."),
        new("ExcludeSelected", ScreenNames.Settings, null, ButtonNames.AddSelected, "LocalGuard never updates the chosen app. It then also gets no security fixes.", GuideEffect.Changes, Undo: "Remove, beside the app."),
        new("ExcludeById", ScreenNames.Settings, null, ButtonNames.AddExclusion, "The same for an app whose package ID you type.", GuideEffect.Changes, Undo: "Remove, beside the app."),
        new("RemoveExclusion", ScreenNames.Settings, null, ButtonNames.RemoveExclusion, "The app gets updates again.", GuideEffect.Changes, Undo: "Add it again."),
        new("OpenDataFolder", ScreenNames.Settings, null, ButtonNames.OpenFolder, "Opens the folder where LocalGuard keeps its data."),
        new("CheckForLocalGuard", ScreenNames.Settings, null, ButtonNames.CheckForUpdates, "Asks GitHub whether a newer LocalGuard exists."),
        new("UpdateLocalGuard", ScreenNames.Settings, null, ButtonNames.UpdateNow, "Downloads the newer LocalGuard, checks it, installs it and opens it again.", GuideEffect.Changes, GuideAdmin.Yes, "Older versions stay available on the GitHub page of LocalGuard."),
        new("ViewReleaseNotes", ScreenNames.Settings, null, ButtonNames.ViewReleaseNotes, "Opens the page about the newest LocalGuard in the browser."),
        new("CheckOwnUpdates", ScreenNames.Settings, null, SettingNames.CheckOwnUpdates, "Online scans also ask GitHub for a newer LocalGuard.", GuideEffect.Changes, Undo: TurnItBack),
        new("ActivateLicense", ScreenNames.Settings, null, ButtonNames.ActivateLicense, "Checks a license key on this PC, without internet.", GuideEffect.Changes, Undo: "Revert Personal, beside it."),
        new("RevertLicense", ScreenNames.Settings, null, ButtonNames.RevertLicense, "Removes the license key from this PC.", GuideEffect.Changes, Undo: "Type the key again.")
    ];
}
