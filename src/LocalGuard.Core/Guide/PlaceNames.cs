namespace LocalGuard.Core.Guide;

// Every name a person reads on a screen, a tab or a button, once. The screens show these names, and the reports send
// people to them, so both always say the same.

/// <summary>The pages in the side menu.</summary>
public static class ScreenNames
{
    /// <summary>Not a page: the part on the left that is always there.</summary>
    public const string SideMenu = "Side menu";

    public const string Home = "Home";
    public const string Updates = "Updates";
    public const string Security = "Security";
    public const string Applications = "Applications";
    public const string Hardware = "Hardware";
    public const string Cleanup = "Cleanup & Repair";
    public const string Recovery = "Recovery";
    public const string Activity = "Activity";
    public const string Settings = "Settings";
}

/// <summary>The tabs of the pages.</summary>
public static class TabNames
{
    public const string Available = "Available";
    public const string Pipeline = "Pipeline";
    public const string Rules = "Rules";
    public const string History = "History";

    public const string Posture = "Posture";
    public const string Vulnerabilities = "Vulnerabilities";
    public const string ExploitProtection = "Exploit Protection";
    public const string StartupAndNetwork = "Startup & Network";

    public const string Installed = "Installed";
    public const string Managers = "Managers";
    public const string Duplicates = "Duplicates";
    public const string Leftovers = "Leftovers";
    public const string WslAndAi = "WSL & AI";

    public const string StorageAndSystem = "Storage & System";
    public const string GpuAndNetwork = "GPU & Network";
    public const string Drivers = "Drivers";
    public const string Reliability = "Reliability";

    public const string CacheCleanup = "Cache Cleanup";
    public const string BigFiles = "Big Files";
    public const string PathAndEnvironment = "PATH & Environment";
    public const string SystemRepair = "System Repair";

    public const string RestoreAndSchedule = "Restore & Schedule";
    public const string SetupLists = "Setup Lists";
    public const string RollbackHistory = "Rollback History";

    public const string Changes = "Changes";
    public const string AuditTrail = "Audit Trail";
    public const string ScanHistory = "Scan History";
    public const string Checks = "Checks";
    public const string Log = "Log";
}

/// <summary>Switches and lists that have their name beside them.</summary>
public static class SettingNames
{
    public const string WhatToUpdate = "What to Update";
    public const string PreviewVersions = "Also Offer Preview Versions";
    public const string WaitForNewVersions = "Wait Before Installing Brand-New Versions";
    public const string MeteredInternet = "Scheduled Updates on Metered Internet";
    public const string ScansKept = "Scan History Kept";
    public const string KeepInTray = "Keep Running in System Tray";
    public const string Anonymize = "Anonymize AI Briefs & Reports";
    public const string ExpandDetails = "Expand Technical Details by Default";
    public const string RefreshInTray = "In-App Refresh While in Tray";
    public const string CheckOwnUpdates = "Check for LocalGuard Updates During Online Scans";

    public const string RestorePointFirst = "Create Restore Point First";
    public const string CleanAfterUpdates = "Clean Safe Package Caches After Updates";

    public const string AlsoCleanWindows = "Also clean Windows Temp & outdated update files";

    public const string ScheduleFrequency = "Frequency";
    public const string ScheduleOnline = "Check Online Updates (Scheduled Scan)";
    public const string ScheduleAlert = "Send Windows Alert on Findings or Updates";
    public const string ScheduleClean = "Clean Safe Package Caches (Auto-Update)";
}
