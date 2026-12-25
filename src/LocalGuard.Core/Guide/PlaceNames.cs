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
    public const string Network = "Network";
    public const string Apps = "Apps";
    public const string Storage = "Storage";
    public const string ThisPc = "This PC";
    public const string Activity = "Activity";
    public const string Settings = "Settings";
}

/// <summary>The tabs of the pages.</summary>
public static class TabNames
{
    public const string Apps = "Apps";
    public const string Store = "Microsoft Store";
    public const string Windows = "Windows";
    public const string DriverUpdates = "Drivers";
    public const string Developers = "For developers";
    public const string NeedYou = "Need you";
    public const string Automatic = "Automatic updates";
    public const string UpdateOptions = "Update options";
    public const string UpdateSources = "Package managers";
    public const string Rules = "Apps with a rule";
    public const string InstalledLately = "Installed lately";

    public const string Antivirus = "Antivirus";
    public const string WindowsProtection = "Windows protection";
    public const string ExtraProtection = "Extra protection";
    public const string KnownHoles = "Known holes";
    public const string StartsWithWindows = "Starts with Windows";
    public const string BrowserAddOns = "Browser add-ons";
    public const string DriverFiles = "Driver files";

    public const string ThisWifi = "This Wi-Fi";
    public const string SavedWifis = "Saved Wi-Fis";
    public const string WebsiteLookups = "Website lookups";
    public const string YourRouter = "Your router";
    public const string Devices = "Devices";
    public const string OnlineNow = "Online now";
    public const string OpenDoors = "Firewall permissions";
    public const string NetworkAccess = "Waiting programs";
    public const string KnownAttackers = "Known attackers";
    public const string PublicLock = "Lock in public networks";

    public const string AllApps = "All apps";
    public const string DeveloperTools = "Developer tools";
    public const string AiTools = "AI tools";
    public const string Duplicates = "Installed twice";
    public const string Leftovers = "Leftovers";

    public const string WhatIsCleaned = "What is cleaned";
    public const string BigFiles = "Big files";
    public const string RecycleBin = "Recycle Bin";
    public const string CleanedLately = "Cleaned lately";

    public const string Drives = "Drives";
    public const string Battery = "Battery";
    public const string Crashes = "Crashes";
    public const string WindowsFiles = "Windows files";
    public const string PathFolders = "PATH";
    public const string AboutThisPc = "About this PC";
    public const string RestorePoints = "Restore points";
    public const string Drivers = "Drivers";
    public const string SetupLists = "List of my apps";

    public const string Changes = "What changed";
    public const string DoneByLocalGuard = "What LocalGuard did";
    public const string EarlierScans = "Earlier scans";
    public const string Checks = "What was checked";
    public const string Reports = "Reports";
    public const string Log = "Log";

    public const string AboutLocalGuard = "About LocalGuard";
    public const string License = "License";
}

/// <summary>Switches and lists that have their name beside them.</summary>
public static class SettingNames
{
    public const string WhatToUpdate = "What to update";
    public const string OwnNetwork = "This is my network";
    public const string PreviewVersions = "Offer unfinished versions";
    public const string WaitForNewVersions = "Wait for brand-new versions";
    public const string MeteredInternet = "Use limited internet";
    public const string ScansKept = "Scans to keep";
    public const string KeepInTray = "Keep running when closed";
    public const string Anonymize = "Hide my name in reports";
    public const string ExpandDetails = "Show technical details";
    public const string RefreshInTray = "Check in the background";
    public const string CheckOwnUpdates = "Look with every online scan";

    public const string ScansOnline = "Every scan looks online";

    public const string RestorePointFirst = "Make a restore point first";
    public const string CloseOpenApps = "Close open apps and open them again";
    public const string GoBackWhenBroken = "Go back when an app no longer starts";
    public const string OpenToTest = "Open each app once to test it";
    public const string CleanAfterUpdates = "Clean up afterwards";

    public const string CleanWindowsTemp = "Old temporary files of Windows";
    public const string CleanWindowsParts = "Replaced parts of Windows";
    public const string CleanThisPlace = "Clean this too";

    public const string ScanByItself = "Scan by itself";
    public const string UpdateByItself = "Update by itself";
    public const string PlannedDay = "Day";
    public const string PlannedTime = "Time";
    public const string ScheduleOnline = "Look online for new versions";
    public const string ScheduleAlert = "Tell me when something is found";
}
