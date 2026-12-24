using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Guide;

/// <summary>
/// The whole app in words: every page, tab and button, what it does, whether Windows asks for permission and how to go back.
/// The reports, the questions before an action and the guide for an AI all read it from here.
/// </summary>
public static partial class AppGuide
{
    public static IReadOnlyList<GuideScreen> Screens { get; } =
    [
        new(ScreenNames.Home, "home", "A score and every open problem, worst first. A click on a problem opens a page that says why and what to do.", []),
        new(ScreenNames.Updates, "updates", "Newer versions of apps, developer tools, drivers and Windows, and how they are installed. Urgent ones are on top.",
        [
            new(TabNames.Apps, "apps", "Waiting updates of apps, and those that are held back with the reason."),
            new(TabNames.Store, "store", "Waiting updates of apps from the Microsoft Store."),
            new(TabNames.Windows, "windows", "Updates of Windows itself and of its Linux part."),
            new(TabNames.DriverUpdates, "drivers", "Newer device drivers. They are optional."),
            new(TabNames.Developers, "developers", "Waiting updates of developer tools and packages."),
            new(TabNames.NeedYou, "you", "Updates that LocalGuard cannot install alone, and apps that no source knows."),
            new(TabNames.Automatic, "auto", "Scans and updates at a fixed time."),
            new(TabNames.UpdateOptions, "options", "What happens before and after updates, and what planned runs may do."),
            new(TabNames.UpdateSources, "sources", "Which package managers updates may come from. Also under Update options."),
            new(TabNames.Rules, "rules", "Apps that skip a version, stay at one or never update."),
            new(TabNames.InstalledLately, "history", "What was updated here, with a way back to the old version.")
        ]),
        new(ScreenNames.Security, "security", "Protection of Windows, known security holes in installed apps, and what starts by itself.",
        [
            new(TabNames.Antivirus, "antivirus", "Whether an antivirus watches this PC, and a scan for malware."),
            new(TabNames.WindowsProtection, "windows", "The protection settings of Windows, each with its state and, where possible, a fix."),
            new(TabNames.ExtraProtection, "extra", "Protections that Windows leaves off, each with what may stop working."),
            new(TabNames.KnownHoles, "holes", "Installed apps with known security holes, and versions that no longer get fixes."),
            new(TabNames.StartsWithWindows, "start", "Apps, services and planned tasks that start by themselves."),
            new(TabNames.BrowserAddOns, "addons", "Add-ons of the browsers, and what they may do."),
            new(TabNames.DriverFiles, "drivers", "Files of device drivers, which have full control over Windows.")
        ]),
        NetworkScreen(),
        new(ScreenNames.Apps, "apps", "Installed apps and packages of all sources, with a search.",
        [
            new(TabNames.AllApps, "all", "Every installed app. Each has a page with its version, source and folder."),
            new(TabNames.DeveloperTools, "dev", "The package managers on this PC, what each one answered, and Linux systems inside Windows."),
            new(TabNames.AiTools, "ai", "AI tools, the servers they use and the space they take."),
            new(TabNames.Duplicates, "twice", "Apps that are installed more than once."),
            new(TabNames.Leftovers, "left", "What uninstalled apps left behind.")
        ]),
        new(ScreenNames.Storage, "storage", "Free space, and temporary files that can go.",
        [
            new(TabNames.WhatIsCleaned, "what", "Every place with temporary files, its size, and whether it is cleaned."),
            new(TabNames.BigFiles, "big", "The biggest files and folders. Deletes nothing."),
            new(TabNames.RecycleBin, "bin", "How much is in the Recycle Bin, and a button to empty it."),
            new(TabNames.CleanedLately, "done", "What was cleaned before, and how much space came free.")
        ]),
        new(ScreenNames.ThisPc, "pc", "Health of the PC, Windows' own repair tools, and copies to go back to.",
        [
            new(TabNames.Drives, "drives", "Health, wear, temperature and free space of each drive."),
            new(TabNames.Battery, "battery", "How much the battery still holds."),
            new(TabNames.Crashes, "crashes", "Apps that crashed and shutdowns nobody asked for."),
            new(TabNames.WindowsFiles, "windows", "Windows' own tools to check and repair itself."),
            new(TabNames.PathFolders, "path", "Folders in which Windows looks for commands: doubles, missing ones and conflicts."),
            new(TabNames.AboutThisPc, "about", "Windows, processor, memory, graphics and network."),
            new(TabNames.RestorePoints, "restore", "Points to which Windows can go back."),
            new(TabNames.Drivers, "drivers", "Installed device drivers, and saved copies of them."),
            new(TabNames.SetupLists, "lists", "Lists of installed apps, to install the same apps on another PC.")
        ]),
        new(ScreenNames.Activity, "activity", "What changed, what LocalGuard did, every check, and reports to save.",
        [
            new(TabNames.Changes, "changes", "What is different since the scan before."),
            new(TabNames.DoneByLocalGuard, "did", "Everything LocalGuard did on this PC, with time and result."),
            new(TabNames.EarlierScans, "scans", "Saved scans, to compare one with now."),
            new(TabNames.Checks, "checks", "Every single check of the last scan with its result."),
            new(TabNames.Reports, "reports", "Reports to copy into an AI, to print or to send."),
            new(TabNames.Log, "log", "The technical log.")
        ]),
        new(ScreenNames.Settings, "settings", "Which updates to install, and how LocalGuard behaves.",
        [
            new(TabNames.AboutLocalGuard, "about", "Its version, its own updates and where it keeps its data."),
            new(TabNames.License, "license", "The license key.")
        ])
    ];

    public static IReadOnlyList<GuideEntry> Entries { get; } = [.. EveryDay(), .. OfNetwork(), .. OfApps(), .. OfStorage(), .. OfThisPc(), .. ReportsAndSettings()];

    private static readonly Dictionary<BrokerActionId, GuideEntry> ByAction = Entries.SelectMany(e => e.Actions.Select(a => (Action: a, Entry: e))).ToDictionary(p => p.Action, p => p.Entry);

    /// <summary>The button that starts this action of the administrator helper.</summary>
    public static GuideEntry? Find(BrokerActionId? action) => action is { } wanted ? ByAction.GetValueOrDefault(wanted) : null;

    public static GuideEntry Get(string id) => Entries.First(e => e.Id == id);

    /// <summary>How to take a change of the administrator helper back. Null when there is no way worth naming.</summary>
    public static string? UndoOf(BrokerActionId action) => action switch
    {
        BrokerActionId.EnableFirewallAllProfiles => "Windows Security → Firewall & network protection switches the firewall off again.",
        BrokerActionId.EnableDefenderPuaProtection => "Windows Security → App & browser control → Reputation-based protection switches the blocking of unwanted apps off again.",
        BrokerActionId.EnableLsaRunAsPpl => LsaProtection.UndoNote(Environment.OSVersion.Version.Build),
        _ => Find(action)?.Undo
    };

    /// <summary>What exactly happens. One button can start different things, so this can say more than the button's own text.</summary>
    public static string? WhatHappens(BrokerActionId action) => action switch
    {
        BrokerActionId.EnableDefenderPuaProtection => "Microsoft Defender also blocks unwanted apps, such as those that show ads or slow the PC down.",
        BrokerActionId.EnableFirewallAllProfiles => "Turns on Windows Firewall for home, work and public networks.",
        BrokerActionId.EnableLsaRunAsPpl => "Windows guards the memory that holds your sign-in secrets, so other programs cannot read it.",
        BrokerActionId.DisableSmbV1 => "Turns off SMBv1, an old way to share files that ransomware has used to spread. Very old network drives and printers may need it.",
        _ => Find(action)?.Purpose
    };

    /// <summary>The button with its place, to name it in a sentence.</summary>
    public static string LinkTo(string id) => $"\"{Get(id).Button}\" under {Get(id).Place}";

    /// <summary>The page with this button, as the app calls it.</summary>
    public static string PathTo(string id) => GuidePlace.To(Get(id)).Path!;

    public static string PlaceOf(string screen, string? tab) => tab is null ? screen : $"{screen} → {tab}";
}
