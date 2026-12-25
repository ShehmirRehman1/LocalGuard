using LocalGuard.Core.Identity;

namespace LocalGuard.Core.Models;

public sealed class SoftwareInventory
{
    /// <summary>Every entry of every list, so an app can be in it more than once.</summary>
    public List<InstalledApplication> Applications { get; set; } = [];

    /// <summary>Every app once.</summary>
    public IReadOnlyList<InstalledApplication> Apps() => SameApp.Once(Applications);

    public List<SoftwareOverlap> Overlaps { get; set; } = [];
    public List<string> DetectedManagers { get; set; } = [];
    public List<WslDistroInfo> WslDistros { get; set; } = [];
    public AiWorkspaceInfo AiWorkspace { get; set; } = new();
}

public sealed class WslDistroInfo
{
    public string Name { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public bool IsDefault { get; set; }
}

public sealed class AiWorkspaceInfo
{
    public List<AiToolInfo> DetectedTools { get; set; } = [];
    public List<McpServerInfo> McpServers { get; set; } = [];
    public List<string> SkillAndPluginDirs { get; set; } = [];
    public List<AiDirectoryBloatItem> DirectoryBloat { get; set; } = [];
}

public sealed class AiDirectoryBloatItem
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public double SizeMb { get; set; }
    public int FileCount { get; set; }
}

public sealed class AiToolInfo
{
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string ResolvedPath { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string Manager { get; set; } = string.Empty;
}

public sealed class McpServerInfo
{
    public string Name { get; set; } = string.Empty;
    public string SourceConfig { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public int ArgCount { get; set; }
    public int EnvVarCount { get; set; }
    public bool IsEnabled { get; set; } = true;
    public bool CanToggleInApp => FilePath.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
}

public sealed class InstalledApplication
{
    public string Name { get; set; } = string.Empty;
    /// <summary>What people call it, when <see cref="Name"/> is only an id. For showing. No rule compares it, because an extension can be called "Python" too.</summary>
    public string? FriendlyName { get; set; }
    public string? PackageId { get; set; }
    public string Version { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string? Publisher { get; set; }
    public string? InstallLocation { get; set; }

    /// <summary>Names of the entries that this app has in the lists of Windows and the Store, as WinGet says.</summary>
    public List<string> WindowsEntries { get; set; } = [];
    public string? CanonicalId { get; set; }
}

public sealed class SoftwareOverlap
{
    public string CanonicalId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public List<InstalledApplication> Installations { get; set; } = [];

    /// <summary>True when the copies break each other, instead of only being listed twice.</summary>
    public bool IsConflict { get; set; }
    public string Explanation { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;

    /// <summary>The same words wherever it is listed.</summary>
    public string InWords() => $"{DisplayName} is installed {(Installations.Count == 2 ? "twice" : $"{Installations.Count} times")}";
}

public sealed class UpdateSummary
{
    public bool OnlineChecksPerformed { get; set; }
    public List<PendingUpdateItem> PendingUpdates { get; set; } = [];

    /// <summary>Display names of package managers that could not answer, so their updates are unknown.</summary>
    public List<string> FailedChecks { get; set; } = [];

    /// <summary>Installed desktop apps that LocalGuard cannot update, because no source knows them for certain.</summary>
    public List<UncoveredApp> Uncovered { get; set; } = [];

    /// <summary>Newer versions that so far only the makers offer.</summary>
    public List<MakerUpdate> FromMakers { get; set; } = [];

    /// <summary>Apps that began to crash with their last update.</summary>
    public List<UpdateTrouble> CrashingSinceUpdate { get; set; } = [];
}

/// <summary>An app that crashed again and again since its update, but not in the two weeks before.</summary>
public sealed class UpdateTrouble
{
    public string Name { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string PreviousVersion { get; set; } = string.Empty;
    public string NewVersion { get; set; } = string.Empty;
    public DateTimeOffset UpdatedUtc { get; set; }
    public int Crashes { get; set; }
    public DateTimeOffset LastCrashUtc { get; set; }
}

/// <summary>An app whose maker has a newer version than every package manager here.</summary>
public sealed class MakerUpdate
{
    public string Name { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string NewVersion { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public string Page { get; set; } = string.Empty;
    public DateOnly FirstSeen { get; set; }

    public string Server => Uri.TryCreate(Url, UriKind.Absolute, out var url) ? url.Host : string.Empty;
}

public enum UncoveredReason
{
    NoCertainMatch = 0,

    /// <summary>The same app from the same maker is in WinGet, and this copy is not older.</summary>
    UpToDate = 1,
    NewerExists = 2,

    /// <summary>WinGet has an app of this name, but its maker does not fit.</summary>
    OtherMaker = 3,
    VersionUnreadable = 4,
    CouldNotSearch = 5
}

public sealed class UncoveredApp
{
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public UncoveredReason Reason { get; set; }

    /// <summary>The newest version that WinGet has under this name, or empty.</summary>
    public string OfferedVersion { get; set; } = string.Empty;
}

public sealed class PendingUpdateItem
{
    public string Name { get; set; } = string.Empty;
    /// <summary>What people call it, when <see cref="Name"/> is only an id. For showing. No rule compares it, because an extension can be called "Python" too.</summary>
    public string? FriendlyName { get; set; }
    public string Id { get; set; } = string.Empty;
    public string CurrentVersion { get; set; } = string.Empty;
    public string AvailableVersion { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public bool RequiresElevation { get; set; }

    /// <summary>Programs that were open during the scan and lock the files of this update, such as "codex".</summary>
    public List<string> BlockedBy { get; set; } = [];

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsBlockedByRunningProcess => BlockedBy.Count > 0;

    [System.Text.Json.Serialization.JsonIgnore]
    public string BlockingReason => BlockedBy.Count == 0 ? string.Empty : $"{string.Join(" and ", BlockedBy.Select(b => b + ".exe"))} {(BlockedBy.Count == 1 ? "is" : "are")} open.";

    public BrokerActionId? SuggestedBrokerAction { get; set; }
    public bool IsTruncated { get; set; }
    public bool IsPreRelease { get; set; }
    /// <summary>The page of this package at its source. It describes the package, not one version.</summary>
    public string? PageUrl { get; set; }

    /// <summary>The folder this app has for itself, or null when that is not certain. Used to see whether the app is open.</summary>
    public string? InstallFolder { get; set; }

    /// <summary>When this version came out, or null when its source does not say.</summary>
    public DateTimeOffset? ReleasedUtc { get; set; }

    /// <summary>The newest version, when it cannot replace the installed one because it comes with another kind of installer. Otherwise null.</summary>
    public string? FreshInstallVersion { get; set; }

    /// <summary>No version can replace the installed one, so an update would always be refused.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool NeedsFreshInstall => FreshInstallVersion is not null && FreshInstallVersion.Equals(AvailableVersion, StringComparison.Ordinal);

    /// <summary>The offered version fits, and an even newer one would need a fresh install.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasNewerByFreshInstall => FreshInstallVersion is not null && !NeedsFreshInstall;
}

/// <summary>What LocalGuard remembers about an offered version: when it first appeared and how often it failed to install.</summary>
public sealed class TrackedUpdateRecord
{
    public string Source { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public DateTimeOffset FirstSeenUtc { get; set; } = DateTimeOffset.UtcNow;
    public int Failures { get; set; }
    public string LastError { get; set; } = string.Empty;

    /// <summary>The app did not start with this version. LastError says how that was noticed.</summary>
    public bool DoesNotStart { get; set; }
}

public sealed class SkippedVersionRecord
{
    public string Source { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string SkippedVersion { get; set; } = string.Empty;
    public DateTimeOffset SkippedUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class PinnedPackageRecord
{
    public string Source { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string PinnedVersion { get; set; } = string.Empty;
    public DateTimeOffset PinnedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Reason { get; set; } = "Pinned by user";
}

public sealed class MaintenancePlan
{
    public UpdateChoices Choices { get; set; } = new();
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public List<MaintenancePlanItem> Items { get; set; } = [];
    public int ApprovedCount => Items.Count(i => i.Disposition == PlanItemDisposition.WillUpdate);
    public int DeferredCount => Items.Count(i => i.Disposition == PlanItemDisposition.DeferredByLock);
    public int OptionalDriverCount => Items.Count(i => i.Disposition == PlanItemDisposition.OptionalDriver);
    public int SkippedCount => Items.Count - ApprovedCount - DeferredCount - OptionalDriverCount;
}

public sealed class MaintenancePlanItem
{
    public int Order { get; set; }
    public PendingUpdateItem Update { get; set; } = new();
    public PlanItemDisposition Disposition { get; set; } = PlanItemDisposition.WillUpdate;
    public string Reason { get; set; } = string.Empty;
}

public sealed class BatchExecutionReport
{
    public DateTimeOffset StartedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset CompletedUtc { get; set; } = DateTimeOffset.UtcNow;
    public int SucceededCount { get; set; }
    public int FailedCount { get; set; }
    public int DeferredCount { get; set; }
    /// <summary>Chosen updates that could not be tried, for example because the app stayed open.</summary>
    public int SkippedCount { get; set; }

    /// <summary>Updates that were in the list but not chosen, or held back by the rules.</summary>
    public int LeftForLaterCount { get; set; }
    public int CancelledCount { get; set; }

    /// <summary>Set when a safety guard stopped the batch before anything changed.</summary>
    public string? SafetyBlockedReason { get; set; }
    public List<string> SafetyWarnings { get; set; } = [];

    /// <summary>Other administrator steps that ran with the same permission.</summary>
    public List<BrokerStepResult> AlsoDone { get; set; } = [];
    public List<BatchExecutionItem> Items { get; set; } = [];
}

public sealed class BatchExecutionItem
{
    public string Name { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string Outcome { get; set; } = string.Empty;
    public bool Verified { get; set; }

    /// <summary>The new version is installed, but the old one is still running.</summary>
    public bool NeedsReopen { get; set; }

    /// <summary>The installer finished, and a restart of the PC completes the update.</summary>
    public bool NeedsRestart { get; set; }

    /// <summary>The new version did not start, so the old one was put back.</summary>
    public bool WentBack { get; set; }
    public string Details { get; set; } = string.Empty;
}

public sealed class WorkstationManifest
{
    public string Schema { get; set; } = "localguard.manifest.v1";
    public DateTimeOffset GeneratedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Platform { get; set; } = string.Empty;
    public string OsEdition { get; set; } = string.Empty;
    public string Architecture { get; set; } = string.Empty;
    public List<string> DetectedManagers { get; set; } = [];
    public List<string> WslDistros { get; set; } = [];
    public List<ManifestPackageEntry> Packages { get; set; } = [];
    public List<ManualApp> ManualApps { get; set; } = [];
}

public sealed class ManifestPackageEntry
{
    public string Source { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string? CanonicalId { get; set; }
    public bool CanAutoInstall { get; set; }
}

public sealed class ManifestVersionDrift
{
    public string Source { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string BaselineVersion { get; set; } = string.Empty;
    public string CurrentVersion { get; set; } = string.Empty;
}

public sealed class ManifestDriftReport
{
    public string BaselineName { get; set; } = string.Empty;
    public DateTimeOffset BaselineCreatedUtc { get; set; }
    public int MatchingCount { get; set; }
    public List<ManifestPackageEntry> MissingPackages { get; set; } = [];
    public List<ManualApp> MissingManualApps { get; set; } = [];
    public List<ManifestVersionDrift> VersionDrifts { get; set; } = [];
    public List<ManifestPackageEntry> ExtraPackages { get; set; } = [];
}
