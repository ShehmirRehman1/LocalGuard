using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

/// <summary>
/// Where a finding is solved in the app. Goes by the kind of finding, never by words in its title.
/// A place without a button means that LocalGuard shows it, but a person has to solve it.
/// </summary>
public static class FindingPlaces
{
    private static readonly GuidePlace Antivirus = new(ScreenNames.Security, TabNames.Antivirus);
    private static readonly GuidePlace Windows = new(ScreenNames.Security, TabNames.WindowsProtection);
    private static readonly GuidePlace Startup = new(ScreenNames.Security, TabNames.StartsWithWindows);
    private static readonly GuidePlace Network = new(ScreenNames.Network, TabNames.NetworkAccess);
    private static readonly GuidePlace Drives = new(ScreenNames.ThisPc, TabNames.Drives);
    private static readonly GuidePlace Drivers = new(ScreenNames.ThisPc, TabNames.Drivers);
    private static readonly GuidePlace Path = new(ScreenNames.ThisPc, TabNames.PathFolders);
    private static readonly GuidePlace Updates = GuidePlace.To(AppGuide.Get("UpdateAll"));

    private static readonly GuidePlace Restart = GuidePlace.To(AppGuide.Get("RestartPc"));

    /// <summary>Outside LocalGuard.</summary>
    private static readonly GuidePlace WindowsUpdate = new("Windows Settings → Windows Update");

    // The first match counts, so the more exact kinds come first
    private static readonly (string Kind, GuidePlace Place)[] Places =
    [
        ("advisory.windows.", GuidePlace.To(AppGuide.Get("InstallWindowsUpdates"))),
        ("advisory.NO-MORE-FIXES", new(ScreenNames.Security, TabNames.KnownHoles)),
        ("advisory.", Updates),
        ("security.startup.", Startup),
        ("security.extensions.", new(ScreenNames.Security, TabNames.BrowserAddOns)),
        ("security.services.", Startup),
        ("security.network.exposed-listeners", Network),
        ("security.hosts.", Network),
        ("security.defender.", Antivirus),
        ("security.av.", Antivirus),
        ("security.", Windows),
        ("network.wifi.", new(ScreenNames.Network, TabNames.ThisWifi)),
        ("network.saved-wifi.", GuidePlace.To(AppGuide.Get("ForgetOpenWifis"))),
        ("network.lookups.", new(ScreenNames.Network, TabNames.WebsiteLookups)),
        ("network.proxy.", new(ScreenNames.Network, TabNames.WebsiteLookups)),
        ("network.guard.", GuidePlace.To(AppGuide.Get("UpdateAttackers"))),
        ("network.doors.gone", GuidePlace.To(AppGuide.Get("CloseOldDoors"))),
        ("network.doors.", new(ScreenNames.Network, TabNames.OpenDoors)),
        ("network.router.", new(ScreenNames.Network, TabNames.YourRouter)),
        ("network.devices.", new(ScreenNames.Network, TabNames.Devices)),
        ("os.lifecycle.", WindowsUpdate),
        ("os.pending-reboot", Restart),
        ("hardware.disk.low-space.", GuidePlace.To(AppGuide.Get("CleanSelected"))),
        ("hardware.disk.", Drives),
        ("hardware.memory", new(ScreenNames.ThisPc, TabNames.AboutThisPc)),
        ("hardware.battery.", new(ScreenNames.ThisPc, TabNames.Battery)),
        ("hardware.drivers.", Drivers),
        ("hardware.gpu.", Drivers),
        ("hardware.reliability.", new(ScreenNames.ThisPc, TabNames.Crashes)),
        ("recovery.", new(ScreenNames.ThisPc, TabNames.RestorePoints)),
        ("software.overlap.", GuidePlace.To(AppGuide.Get("UninstallDuplicate"))),
        ("diagnostics.path.missing", GuidePlace.To(AppGuide.Get("CleanPath"))),
        ("diagnostics.path.", Path),
        ("diagnostics.env.", Path),
        ("diagnostics.process.locks", GuidePlace.To(AppGuide.Get("CloseOpenApps"))),
        ("maintenance.cache.", GuidePlace.To(AppGuide.Get("CleanSelected"))),
        ("reliability.after-update.", GuidePlace.To(AppGuide.Get("GoBack"))),
        ("updates.", Updates),
        ("decl.updates.", Updates),
        ("decl.drivers.", Drivers),
        ("decl.os.long-uptime", Restart),
        ("decl.recovery.", GuidePlace.To(AppGuide.Get("CreateRestorePoint"))),
        ("decl.security.", Network)
    ];

    /// <summary>Null when there is nothing to do.</summary>
    /// <param name="posture">The scan's security checks. A finding about one of them leads to the button of that check.</param>
    public static GuidePlace? For(DiagnosticFinding finding, SecurityPosture posture)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentNullException.ThrowIfNull(posture);
        if (AppGuide.Find(finding.SuggestedBrokerAction) is { } direct) return GuidePlace.To(direct);
        const string security = "security.";
        return finding.RuleId.StartsWith(security, StringComparison.Ordinal) && posture.Checks.Find(c => c.Id == finding.RuleId[security.Length..]) is { } check
            ? For(check)
            : Find(finding.RuleId);
    }

    public static GuidePlace For(SecurityCheckResult check)
    {
        ArgumentNullException.ThrowIfNull(check);
        // A normal setting is on another page than the extra protections, though the same action turns both on
        return check.SuggestedBrokerAction is BrokerActionId.ProtectionTurnOn ? GuidePlace.To(AppGuide.Get("TurnOnSetting"))
            : AppGuide.Find(check.SuggestedBrokerAction) is { } entry ? GuidePlace.To(entry)
            : check.Status == HealthStatus.Unknown ? GuidePlace.To(AppGuide.Get("CheckWithAdmin"))
            : IsAboutAntivirus(check) ? Antivirus
            : Windows;
    }

    /// <summary>Whether a check is on the page of the antivirus.</summary>
    public static bool IsAboutAntivirus(SecurityCheckResult check) =>
        check.Id.StartsWith("defender.", StringComparison.Ordinal) || check.Id.StartsWith("av.", StringComparison.Ordinal) || Security.ProtectionCatalog.Find(check.ProtectionId) is { IsDefenderPreference: true };

    private static GuidePlace? Find(string ruleId) => Array.Find(Places, p => ruleId.StartsWith(p.Kind, StringComparison.Ordinal)).Place;
}
