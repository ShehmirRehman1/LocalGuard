using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

/// <summary>
/// Where a finding is solved in the app. Goes by the kind of finding, never by words in its title.
/// A place without a button means that LocalGuard shows it, but a person has to solve it.
/// </summary>
public static class FindingPlaces
{
    private static readonly GuidePlace Posture = new(ScreenNames.Security, TabNames.Posture);
    private static readonly GuidePlace Startup = new(ScreenNames.Security, TabNames.StartupAndNetwork);
    private static readonly GuidePlace Drives = new(ScreenNames.Hardware, TabNames.StorageAndSystem);
    private static readonly GuidePlace Drivers = new(ScreenNames.Hardware, TabNames.Drivers);
    private static readonly GuidePlace Reliability = new(ScreenNames.Hardware, TabNames.Reliability);
    private static readonly GuidePlace Path = new(ScreenNames.Cleanup, TabNames.PathAndEnvironment);
    private static readonly GuidePlace Updates = GuidePlace.To(AppGuide.Get("UpdateSelected"));

    /// <summary>Outside LocalGuard.</summary>
    public static readonly GuidePlace Restart = new("Windows Start menu → Power → Restart");
    private static readonly GuidePlace WindowsUpdate = new("Windows Settings → Windows Update");

    // The first match counts, so the more exact kinds come first
    private static readonly (string Kind, GuidePlace Place)[] Places =
    [
        ("advisory.windows.", GuidePlace.To(AppGuide.Get("InstallWindowsUpdates"))),
        ("advisory.NO-MORE-FIXES", new(ScreenNames.Security, TabNames.Vulnerabilities)),
        ("advisory.", Updates),
        ("security.startup.", Startup),
        ("security.extensions.", Startup),
        ("security.services.", Startup),
        ("security.network.exposed-listeners", Startup),
        ("security.hosts.", Startup),
        ("security.", Posture),
        ("os.lifecycle.", WindowsUpdate),
        ("os.pending-reboot", Restart),
        ("hardware.disk.low-space.", GuidePlace.To(AppGuide.Get("CleanSelected"))),
        ("hardware.disk.", Drives),
        ("hardware.memory", Drives),
        ("hardware.battery.", Drives),
        ("hardware.drivers.", Drivers),
        ("hardware.gpu.", Drivers),
        ("hardware.reliability.", Reliability),
        ("recovery.", new(ScreenNames.Recovery, TabNames.RestoreAndSchedule)),
        ("software.overlap.", GuidePlace.To(AppGuide.Get("UninstallDuplicate"))),
        ("diagnostics.path.missing", GuidePlace.To(AppGuide.Get("CleanPath"))),
        ("diagnostics.path.", Path),
        ("diagnostics.env.", Path),
        ("diagnostics.process.locks", GuidePlace.To(AppGuide.Get("CloseOpenApps"))),
        ("maintenance.cache.", GuidePlace.To(AppGuide.Get("CleanSelected"))),
        ("reliability.after-update.", GuidePlace.To(AppGuide.Get("RollBack"))),
        ("updates.", Updates),
        ("decl.updates.", Updates),
        ("decl.drivers.", Drivers),
        ("decl.os.long-uptime", Restart),
        ("decl.recovery.", GuidePlace.To(AppGuide.Get("CreateRestorePoint"))),
        ("decl.security.", Startup)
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
        // On the Posture tab every fix has the same button
        return check.SuggestedBrokerAction is BrokerActionId.ProtectionTurnOn ? GuidePlace.To(AppGuide.Get("FixThisSetting"))
            : AppGuide.Find(check.SuggestedBrokerAction) is { } entry ? GuidePlace.To(entry)
            : check.Status == HealthStatus.Unknown ? GuidePlace.To(AppGuide.Get("CheckWithAdmin"))
            : Posture;
    }

    private static GuidePlace? Find(string ruleId) => Array.Find(Places, p => ruleId.StartsWith(p.Kind, StringComparison.Ordinal)).Place;
}
