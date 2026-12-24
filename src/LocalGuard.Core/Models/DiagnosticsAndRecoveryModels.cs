namespace LocalGuard.Core.Models;

public sealed class DiagnosticsReport
{
    public List<PathDuplicate> DuplicatePathEntries { get; set; } = [];
    public List<string> MissingPathDirectories { get; set; } = [];
    public List<CommandShadow> CommandShadows { get; set; } = [];
    public List<RunningLockProcess> RunningLockProcesses { get; set; } = [];
    public List<BrokenEnvVar> BrokenEnvVars { get; set; } = [];
    public List<CacheFootprintItem> CacheFootprints { get; set; } = [];

    /// <summary>When the previous Windows was put aside in C:\Windows.old, or null when there is none.</summary>
    public DateTimeOffset? PreviousWindowsUtc { get; set; }

    /// <summary>What is in the Recycle Bin of this account, on all drives. Null when Windows did not tell.</summary>
    public RecycleBinContents? RecycleBin { get; set; }
    public double TotalReclaimableCacheMb => Math.Round(CacheFootprints.Where(c => c.IsSafeCache).Sum(c => c.SizeMb ?? 0), 2);
}

public sealed record RecycleBinContents(double SizeMb, long Items)
{
    /// <summary>"Things", because a deleted folder counts as one, whatever is in it.</summary>
    public string CountText => Items == 1 ? "1 thing" : $"{Items} things";
}

public sealed class PathDuplicate
{
    public string Directory { get; set; } = string.Empty;
    public int Count { get; set; }
}

public sealed class CommandShadow
{
    public string Command { get; set; } = string.Empty;
    public string WinningPath { get; set; } = string.Empty;
    public List<string> ShadowedPaths { get; set; } = [];
}

public sealed class RunningLockProcess
{
    public string ProcessName { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string? ExecutablePath { get; set; }
    public string ImpactNote { get; set; } = string.Empty;
}

public sealed class BrokenEnvVar
{
    public string Name { get; set; } = string.Empty;
    public string RedactedValue { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
}

public sealed class CacheFootprintItem
{
    public string CategoryId { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;

    /// <summary>What the user notices after cleaning, or empty.</summary>
    public string Note { get; set; } = string.Empty;
    public bool Exists { get; set; }

    /// <summary>Null when the size could not be measured.</summary>
    public double? SizeMb { get; set; }
    public bool IsSafeCache { get; set; }
    public SafetyClassification RiskLevel { get; set; } = SafetyClassification.Routine;
    public bool IsSelectedForCleanup { get; set; } = true;
}

public sealed class CleanupHistoryRecord
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Category { get; set; } = string.Empty;
    public double ReclaimedMb { get; set; }
    public int ItemsRemoved { get; set; }
    public string Details { get; set; } = string.Empty;
}

public sealed class ManifestBaselineRecord
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Platform { get; set; } = string.Empty;
    public string ManifestJson { get; set; } = string.Empty;
}

public sealed class PackageRollbackRecord
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Source { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string PackageName { get; set; } = string.Empty;
    public string PreviousVersion { get; set; } = string.Empty;
    public string NewVersion { get; set; } = string.Empty;
    public bool RolledBack { get; set; }
    public string Notes { get; set; } = string.Empty;
    public string? InstallFolder { get; set; }
    public bool CanRollbackNow => !RolledBack && !string.IsNullOrWhiteSpace(PreviousVersion);
}

public sealed class DriverBackupRecord
{
    public string Id { get; set; } = string.Empty;
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string BackupPath { get; set; } = string.Empty;

    /// <summary>Null when the files of the backup could not be counted.</summary>
    public int? DriverCount { get; set; }
    public string Notes { get; set; } = string.Empty;
}

public sealed class RecoveryInfo
{
    public bool? SystemRestoreEnabled { get; set; }
    public string SystemRestoreSummary { get; set; } = "Unknown";

    /// <summary>Null when Windows did not show them, which is not the same as having none.</summary>
    public List<RestorePointInfo>? RestorePoints { get; set; }

    /// <summary>When LocalGuard starts by itself. Null when Windows did not say, which is not the same as never.</summary>
    public List<PlannedRun>? PlannedRuns { get; set; }

    public string DescribePlannedRuns() => PlannedRuns switch
    {
        null => "Unknown",
        [] => "LocalGuard does not start by itself.",
        _ => $"{string.Join(", ", PlannedRuns.Select(r => r.Describe()))}."
    };
}

public sealed class RestorePointInfo
{
    public long SequenceNumber { get; set; }
    public DateTimeOffset? CreationTimeUtc { get; set; }
    public string Description { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty;
}

public sealed class TrendReport
{
    public int SnapshotsAnalyzed { get; set; }
    public string Summary { get; set; } = "Need at least 2 scans to calculate trends.";
    public List<TrendIndicator> Indicators { get; set; } = [];
}

public sealed class TrendIndicator
{
    public string Metric { get; set; } = string.Empty;
    public string Direction { get; set; } = "Stable";
    public HealthStatus Status { get; set; } = HealthStatus.Healthy;
    public string Detail { get; set; } = string.Empty;
}

public sealed class DiagnosticFinding
{
    public string RuleId { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public FindingSeverity Severity { get; set; }
    public string Title { get; set; } = string.Empty;
    public string PlainSummary { get; set; } = string.Empty;
    public string TechnicalDetails { get; set; } = string.Empty;
    public string Recommendation { get; set; } = string.Empty;
    public SafetyClassification Safety { get; set; } = SafetyClassification.ReadOnly;
    public BrokerActionId? SuggestedBrokerAction { get; set; }
    public string? SuggestedTargetId { get; set; }
}

public sealed class AuditRecord
{
    public long Id { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Source { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string PrivilegeLevel { get; set; } = "StandardUser";
    public string Result { get; set; } = string.Empty;
    public string VerificationStatus { get; set; } = "NotRequired";
    public string Details { get; set; } = string.Empty;
}

public sealed class SnapshotDiff
{
    public DateTimeOffset PreviousTimestampUtc { get; set; }
    public DateTimeOffset CurrentTimestampUtc { get; set; }
    public List<InstalledApplication> AddedApplications { get; set; } = [];
    public List<InstalledApplication> RemovedApplications { get; set; } = [];
    public List<VersionChange> UpdatedApplications { get; set; } = [];
    public List<DiagnosticFinding> NewFindings { get; set; } = [];
    public List<DiagnosticFinding> ResolvedFindings { get; set; } = [];

    /// <summary>What cannot be compared, because a check failed in one of the two scans.</summary>
    public List<string> NotComparable { get; set; } = [];
}

public sealed class VersionChange
{
    public string Name { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string PreviousVersion { get; set; } = string.Empty;
    public string CurrentVersion { get; set; } = string.Empty;
}

public sealed class BrokerRequest
{
    public BrokerActionId Action { get; set; }
    public string? TargetId { get; set; }
    public string? TargetVersion { get; set; }

    /// <summary>Only for going back with WinGet: the kind of installer that replaces the installed app.</summary>
    public string? InstallerType { get; set; }
    public string Reason { get; set; } = string.Empty;
}

public sealed class BrokerResult
{
    public bool Succeeded { get; set; }
    public int ExitCode { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string RedactedOutput { get; set; } = string.Empty;
    public DateTimeOffset CompletedUtc { get; set; } = DateTimeOffset.UtcNow;
}
