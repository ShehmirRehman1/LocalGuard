using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

/// <summary>
/// The whole app in words: every page, tab and button, what it does, whether Windows asks for permission and how to go back.
/// The reports, the questions before an action and the guide for an AI all read it from here.
/// </summary>
public static partial class AppGuide
{
    public static IReadOnlyList<GuideScreen> Screens { get; } =
    [
        new(ScreenNames.Home, "Overview", "The state of the PC at a glance: a score, what could not be checked, and what needs attention, worst first.", []),
        new(ScreenNames.Updates, "Updates", "Newer versions of apps, developer tools, drivers and Windows, and how they are installed.",
        [
            new(TabNames.Available, "Pending", "Every waiting update with its reason, and what is held back and why."),
            new(TabNames.Pipeline, "Pipeline", "One guided run: look, plan, restore point, update, check."),
            new(TabNames.Rules, "Rules", "Versions you skipped, apps you pinned and apps you excluded."),
            new(TabNames.History, "History", "Which updates ran before and how they ended.")
        ]),
        new(ScreenNames.Security, "Security", "Protection settings of Windows, known security holes in installed apps, and what starts by itself.",
        [
            new(TabNames.Posture, "Posture", "The protection settings of Windows, each with its state and, where possible, a fix."),
            new(TabNames.Vulnerabilities, "Advisories", "Installed apps with known security holes, and versions that no longer get fixes."),
            new(TabNames.ExploitProtection, "Asr", "Extra protections that Windows leaves off, each with what may stop working."),
            new(TabNames.StartupAndNetwork, "Persistence", "What starts with Windows, browser extensions, services, open ports, tasks and driver files.")
        ]),
        new(ScreenNames.Applications, "Applications", "Installed apps and packages of all sources.",
        [
            new(TabNames.Installed, "Installed", "Every installed app with version, source and folder."),
            new(TabNames.Managers, "Ecosystems", "The package managers on this PC and what each one answered."),
            new(TabNames.Duplicates, "Overlaps", "Apps that are installed more than once, and pinned apps."),
            new(TabNames.Leftovers, "Leftovers", "What uninstalled apps left behind."),
            new(TabNames.WslAndAi, "Workspace", "Linux systems inside Windows, AI tools and the servers they use.")
        ]),
        new(ScreenNames.Hardware, "Hardware", "The parts of the PC and their health.",
        [
            new(TabNames.StorageAndSystem, "Storage", "Drives with wear and free space, memory, processor and battery."),
            new(TabNames.GpuAndNetwork, "Components", "Graphics cards and network adapters."),
            new(TabNames.Drivers, "Drivers", "Device drivers with age and signature, and saved backups."),
            new(TabNames.Reliability, "Reliability", "Crashes and unexpected shutdowns.")
        ]),
        new(ScreenNames.Cleanup, "Diagnostics", "Free space, tidy the PATH and repair Windows files.",
        [
            new(TabNames.CacheCleanup, "Cache", "Temporary files and caches with their size, and the Recycle Bin."),
            new(TabNames.BigFiles, "Space", "The biggest files and folders. Deletes nothing."),
            new(TabNames.PathAndEnvironment, "Path", "Folders in which Windows looks for commands: doubles, missing ones and conflicts."),
            new(TabNames.SystemRepair, "Repair", "Windows' own check and repair tools.")
        ]),
        new(ScreenNames.Recovery, "Recovery", "Restore points, automatic runs, lists of apps for a new PC and older versions.",
        [
            new(TabNames.RestoreAndSchedule, "Restore", "Windows restore points, and scans or updates at a fixed time."),
            new(TabNames.SetupLists, "Baselines", "Lists of installed apps, to install the same apps on another PC."),
            new(TabNames.RollbackHistory, "Rollback", "Updated apps whose old version can be put back.")
        ]),
        new(ScreenNames.Activity, "Activity", "What changed, what LocalGuard did, every check, and reports to save.",
        [
            new(TabNames.Changes, "Diff", "What is different since the scan before."),
            new(TabNames.AuditTrail, "Audit", "Everything LocalGuard did on this PC, with time and result."),
            new(TabNames.ScanHistory, "History", "Saved scans to compare."),
            new(TabNames.Checks, "Checks", "Every single check of the last scan with its result."),
            new(TabNames.Log, "Log", "The technical log.")
        ]),
        new(ScreenNames.Settings, "Settings", "How LocalGuard behaves, exclusions, stored data, its own updates and the license.", [])
    ];

    public static IReadOnlyList<GuideEntry> Entries { get; } = [.. EveryDay(), .. AppsAndHardware(), .. Care(), .. ReportsAndSettings()];

    private static readonly Dictionary<BrokerActionId, GuideEntry> ByAction = Entries.SelectMany(e => e.Actions.Select(a => (Action: a, Entry: e))).ToDictionary(p => p.Action, p => p.Entry);

    /// <summary>The button that starts this action of the administrator helper.</summary>
    public static GuideEntry? Find(BrokerActionId? action) => action is { } wanted ? ByAction.GetValueOrDefault(wanted) : null;

    public static GuideEntry Get(string id) => Entries.First(e => e.Id == id);

    /// <summary>What exactly happens. One button can start different things, so this can say more than the button's own text.</summary>
    public static string? WhatHappens(BrokerActionId action) => action switch
    {
        BrokerActionId.EnableDefenderPuaProtection => "Microsoft Defender also blocks unwanted apps, such as those that show ads or slow the PC down.",
        BrokerActionId.EnableFirewallAllProfiles => "Turns on Windows Firewall for home, work and public networks.",
        BrokerActionId.EnableLsaRunAsPpl => "Windows guards the memory that holds your sign-in secrets, so other programs cannot read it.",
        BrokerActionId.DisableSmbV1 => "Turns off SMBv1, an old way to share files that ransomware has used to spread. Very old network drives and printers may need it.",
        _ => Find(action)?.Purpose
    };

    public static string PlaceOf(string screen, string? tab) => tab is null ? screen : $"{screen} → {tab}";
}
