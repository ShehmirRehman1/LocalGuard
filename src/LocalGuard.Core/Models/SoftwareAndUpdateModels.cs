namespace LocalGuard.Core.Models;

public sealed class SoftwareInventory
{
    public List<InstalledApplication> Applications { get; set; } = [];
    public List<SoftwareOverlap> Overlaps { get; set; } = [];
    public List<string> DetectedManagers { get; set; } = [];
    public List<string> DiscoveryNotes { get; set; } = [];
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
    public bool HasRedactedEnvVars => EnvVarCount > 0;
}

public sealed class InstalledApplication
{
    public string Name { get; set; } = string.Empty;
    public string? PackageId { get; set; }
    public string Version { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string? Publisher { get; set; }
    public string? InstallLocation { get; set; }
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
}

public sealed class UpdateSummary
{
    public bool OnlineChecksPerformed { get; set; }
    public List<PendingUpdateItem> PendingUpdates { get; set; } = [];
    public List<string> Notes { get; set; } = [];

    /// <summary>Display names of package managers that could not answer, so their updates are unknown.</summary>
    public List<string> FailedChecks { get; set; } = [];
}

public sealed class PendingUpdateItem
{
    public string Name { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string CurrentVersion { get; set; } = string.Empty;
    public string AvailableVersion { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public bool RequiresElevation { get; set; }
    public bool IsBlockedByRunningProcess { get; set; }
    public string? BlockingReason { get; set; }
    public BrokerActionId? SuggestedBrokerAction { get; set; }
    public bool IsTruncated { get; set; }
    public bool IsPreRelease { get; set; }
    public string? ReleaseNotesUrl { get; set; }

    /// <summary>When this version came out, or null when its source does not say.</summary>
    public DateTimeOffset? ReleasedUtc { get; set; }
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
    public MaintenanceProfile Profile { get; set; } = MaintenanceProfile.Balanced;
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
    public bool RequiresReview { get; set; }
}

public sealed class BatchExecutionReport
{
    public DateTimeOffset StartedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset CompletedUtc { get; set; } = DateTimeOffset.UtcNow;
    public int SucceededCount { get; set; }
    public int FailedCount { get; set; }
    public int DeferredCount { get; set; }
    public int SkippedCount { get; set; }
    public int CancelledCount { get; set; }

    /// <summary>Set when a safety guard stopped the batch before anything changed.</summary>
    public string? SafetyBlockedReason { get; set; }
    public List<string> SafetyWarnings { get; set; } = [];
    public List<BatchExecutionItem> Items { get; set; } = [];
}

public sealed class BatchExecutionItem
{
    public string Name { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string Outcome { get; set; } = string.Empty;
    public bool Verified { get; set; }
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
    public List<ManifestVersionDrift> VersionDrifts { get; set; } = [];
    public List<ManifestPackageEntry> ExtraPackages { get; set; } = [];
}
