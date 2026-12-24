using System.Globalization;
using System.Text.Json.Serialization;

namespace LocalGuard.Core.Models;

public sealed class SecurityPosture
{
    public List<SecurityCheckResult> Checks { get; set; } = [];
    public List<StartupEntry> StartupEntries { get; set; } = [];
    public List<BrowserExtension> BrowserExtensions { get; set; } = [];
    public List<ScheduledTaskEntry> ScheduledTasks { get; set; } = [];
    public List<ServiceSecurityEntry> ThirdPartyServices { get; set; } = [];
    public List<NetworkListenerEntry> NetworkListeners { get; set; } = [];
    public List<VulnerabilityAdvisoryMatch> AdvisoryMatches { get; set; } = [];
    /// <summary>What the security list could and could not check, or null when no list was downloaded yet.</summary>
    public HoleCoverage? HoleCoverage { get; set; }

    /// <summary>Holes that went away in the last year, newest first.</summary>
    public List<ClosedHoleGroup> ClosedHoles { get; set; } = [];

    /// <summary>Null when the hosts file could not be read.</summary>
    public int? CustomHostsEntriesCount { get; set; }
    public List<string> CustomHostsEntries { get; set; } = [];
    public bool? ExploitProtectionEnabled { get; set; }
    public string ExploitProtectionSummary { get; set; } = string.Empty;
    public List<AsrRuleStatus> AsrRules { get; set; } = [];

    /// <summary>Optional protections Windows leaves off. They are offers, so they never count as problems.</summary>
    public List<ExtraProtection> ExtraProtections { get; set; } = [];
    public List<KernelDriverFile> KernelDrivers { get; set; } = [];
}

public sealed class ExtraProtection
{
    public string Id { get; set; } = string.Empty;

    /// <summary>Null when the setting could not be read.</summary>
    public bool? IsOn { get; set; }
    public int? CurrentValue { get; set; }
}

public sealed class KernelDriverFile
{
    public string Path { get; set; } = string.Empty;
    public string ShortHash { get; set; } = string.Empty;
    public bool IsRunning { get; set; }
}

public enum WindowsPatchState
{
    /// <summary>The list has no records for this Windows build. Unknown, not safe.</summary>
    NotInList = 0,
    UpToDate = 1,
    PatchesMissing = 2
}

public sealed class AsrRuleStatus
{
    public string RuleId { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Mode { get; set; } = string.Empty;
}

public sealed class SecurityCheckResult
{
    public string Id { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public HealthStatus Status { get; set; } = HealthStatus.Unknown;
    public string PlainSummary { get; set; } = string.Empty;
    public string TechnicalDetails { get; set; } = string.Empty;
    public string? RecommendedActionText { get; set; }
    public BrokerActionId? SuggestedBrokerAction { get; set; }
    public SafetyClassification Safety { get; set; } = SafetyClassification.ReadOnly;

    /// <summary>The entry in the protection catalog behind this check, when LocalGuard can change and undo it.</summary>
    public string? ProtectionId { get; set; }
    public int? CurrentValue { get; set; }
}

public sealed class StartupEntry
{
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string? ResolvedTargetPath { get; set; }

    /// <summary>True when somebody switched it off, for example in the Task Manager. It then does not start.</summary>
    public bool IsSwitchedOff { get; set; }
    public string Location { get; set; } = string.Empty;
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }

    /// <summary>True for places that are empty on a normal PC and that malware likes to use.</summary>
    public bool IsUnusual { get; set; }
    public string WhyUnusual { get; set; } = string.Empty;
}

public sealed class ScheduledTaskEntry
{
    public string TaskName { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Author { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string NextRun { get; set; } = string.Empty;
    public string? ResolvedTargetPath { get; set; }
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }
}

public sealed class NetworkListenerEntry
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int Port { get; set; }
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public bool IsExposedExternally { get; set; }
}

public sealed class VulnerabilityAdvisoryMatch
{
    public string AdvisoryId { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string ProductName { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public AdvisoryConfidence Confidence { get; set; } = AdvisoryConfidence.Suspected;
    public FindingSeverity Severity { get; set; } = FindingSeverity.Medium;
    public string Summary { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
    public string? PackageId { get; set; }

    /// <summary>Which entry of the security list this came from, or null for other findings.</summary>
    public string? ListProductId { get; set; }

    /// <summary>True when patches of Windows itself are missing, not of an app.</summary>
    public bool IsWindowsItself { get; set; }

    /// <summary>All open holes, most urgent first. Empty for lifecycle and package findings.</summary>
    public List<string> CveIds { get; set; } = [];
    public List<string> ExploitedCveIds { get; set; } = [];

    /// <summary>Highest EPSS probability (0 to 1) of an attack in the next 30 days, or null when nobody has rated it.</summary>
    public double? AttackLikelihood { get; set; }

    [JsonIgnore]
    public string AttackChanceText => (ExploitedCveIds.Count, AttackLikelihood) switch
    {
        ( > 0, _) => "Attacks are already happening",
        (_, null) => string.Empty,
        (_, < 0.01) => "Under 1% chance of attack in the next 30 days",
        (_, { } chance) => string.Create(CultureInfo.InvariantCulture, $"{Math.Floor(chance * 100):0}% chance of attack in the next 30 days")
    };

    /// <summary>The version that closes every open hole, or null when no such version was published.</summary>
    public string? FixedInVersion { get; set; }
    public HoleFixState FixState { get; set; } = HoleFixState.NotChecked;

    /// <summary>When LocalGuard first saw the oldest of these holes on this PC, or null when it keeps no record of them.</summary>
    public DateTimeOffset? FoundUtc { get; set; }
}

/// <summary>Why a hole is no longer on this PC.</summary>
public enum HoleOutcome
{
    Open = 0,
    VersionChanged = 1,
    AppRemoved = 2,

    /// <summary>Nothing changed on the PC. The security list no longer counts the hole for this version.</summary>
    ListCorrected = 3
}

/// <summary>Holes of one product that went away in the same scan.</summary>
public sealed class ClosedHoleGroup
{
    public string ProductName { get; set; } = string.Empty;
    public string FromVersion { get; set; } = string.Empty;

    /// <summary>Empty when the app was removed.</summary>
    public string ToVersion { get; set; } = string.Empty;
    public DateTimeOffset FoundUtc { get; set; }
    public DateTimeOffset ClosedUtc { get; set; }
    public HoleOutcome Outcome { get; set; }
    public List<string> CveIds { get; set; } = [];
    public List<string> ExploitedCveIds { get; set; } = [];

    public string DescribeReason() => Outcome switch
    {
        HoleOutcome.AppRemoved => $"Version {FromVersion} is no longer on this PC",
        HoleOutcome.ListCorrected => $"Nothing changed on this PC. The security list no longer counts this for version {FromVersion}",
        _ when FromVersion.Length == 0 || ToVersion.Length == 0 => "A newer version is here now",
        _ => $"Version {FromVersion} is now {ToVersion}"
    };
}

public enum HoleFixState
{
    NotChecked = 0,
    UpdateClosesIt = 1,
    UpdateMayCloseIt = 2,
    UpdateIsNotEnough = 3,
    NoUpdateFound = 4
}

public sealed class HoleCoverage
{
    public DateTimeOffset ListGeneratedUtc { get; set; }

    /// <summary>A list this old misses new holes. It can also mean that something is blocking the download.</summary>
    public bool IsOutdated(DateTimeOffset now) => now - ListGeneratedUtc > TimeSpan.FromDays(7);

    /// <summary>Null when this is not a Windows PC.</summary>
    public WindowsPatchState? Windows { get; set; }
    public int DriversChecked { get; set; }

    public int AppsTotal { get; set; }
    public int AppsChecked { get; set; }

    /// <summary>Apps nobody publishes hole records for, or that LocalGuard does not recognise yet. Unknown, not safe.</summary>
    public List<string> AppsWithoutData { get; set; } = [];
    public List<string> AppsWithUnreadableVersion { get; set; } = [];

    // What the history of holes needs, by product id of the list. Not part of the scan itself.
    internal Dictionary<string, List<string>> CheckedVersions { get; } = new(StringComparer.Ordinal);
    internal HashSet<string> UnreadableProducts { get; } = new(StringComparer.Ordinal);
    internal HashSet<string> AbsentProducts { get; } = new(StringComparer.Ordinal);

    internal void AddChecked(string productId, string version)
    {
        if (!CheckedVersions.TryGetValue(productId, out var versions)) CheckedVersions[productId] = versions = [];
        versions.Add(version);
    }
}

public sealed class ServiceSecurityEntry
{
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ImagePath { get; set; } = string.Empty;
    public string StartType { get; set; } = "Auto";
    public bool? IsAuthenticodeSigned { get; set; }
    public string? Publisher { get; set; }
}
