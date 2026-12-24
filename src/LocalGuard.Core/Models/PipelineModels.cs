using LocalGuard.Core.Coverage;

namespace LocalGuard.Core.Models;

public sealed class BrokerBatchStep
{
    public string StepId { get; set; } = Guid.NewGuid().ToString("N");
    public BrokerActionId Action { get; set; }
    public string? TargetId { get; set; }
    public string? TargetVersion { get; set; }

    /// <summary>Only for going back with WinGet: the kind of installer that replaces the installed app.</summary>
    public string? InstallerType { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
}

public sealed class BrokerBatchRequest
{
    public string SessionToken { get; set; } = string.Empty;
    public List<BrokerBatchStep> Steps { get; set; } = [];
}

public sealed class BrokerStreamEvent
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string EventType { get; set; } = "OutputLine"; // Auth, StepStarted, OutputLine, StepCompleted, BatchCompleted, Error
    public string? StepId { get; set; }
    public string Message { get; set; } = string.Empty;
    public int? ExitCode { get; set; }
    public bool? Succeeded { get; set; }
}

public sealed class BrokerStepResult
{
    public string StepId { get; set; } = string.Empty;
    public BrokerActionId Action { get; set; }
    public string? TargetId { get; set; }
    public bool Succeeded { get; set; }
    public int ExitCode { get; set; }
    public string Summary { get; set; } = string.Empty;
    public string RedactedOutput { get; set; } = string.Empty;

    /// <summary>The helper went away before it said how this step ended, so the change may have been made.</summary>
    public bool IsAnswerMissing { get; set; }
}

public sealed class BrokerBatchResult
{
    public bool Succeeded { get; set; }
    public int CompletedCount { get; set; }
    public int FailedCount { get; set; }
    public bool Cancelled { get; set; }

    /// <summary>Why the administrator helper did not do its work, in plain words. Null when it ran.</summary>
    public string? FailureReason { get; set; }
    public List<BrokerStepResult> StepResults { get; set; } = [];
}

public sealed class PipelineOptions
{
    public bool IncludeOnlineChecks { get; set; }
    public bool DryRun { get; set; }
    public bool CreateRestorePointBeforeChanges { get; set; } = true;
    public UpdateChoices Choices { get; set; } = new();
    public List<string> ExcludedPackageIds { get; set; } = [];
    public List<string> OnlySources { get; set; } = [];
    public double MinFreeSystemDriveGb { get; set; } = 2.0;
    public int MaxSnapshotsRetained { get; set; } = 30;

    /// <summary>True for a scheduled run: nobody may be there to answer Windows or to see an app open.</summary>
    public bool Unattended { get; set; }
}

public sealed class PipelineStageState
{
    public PipelineStageId Stage { get; set; }
    public string Title { get; set; } = string.Empty;
    public PipelineStageStatus Status { get; set; } = PipelineStageStatus.Pending;
    public DateTimeOffset? StartedUtc { get; set; }
    public DateTimeOffset? CompletedUtc { get; set; }
    public long DurationMs { get; set; }
    public string Summary { get; set; } = string.Empty;
}

public sealed class PipelineLogEntry
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public PipelineStageId Stage { get; set; }
    public string Level { get; set; } = "Info"; // Info, Warn, Error, Output
    public string Message { get; set; } = string.Empty;
}

public sealed class PipelineVerificationItem
{
    public string Name { get; set; } = string.Empty;
    public string Id { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
    public string PreviousVersion { get; set; } = string.Empty;
    public string TargetVersion { get; set; } = string.Empty;
    public string ObservedPostVersion { get; set; } = string.Empty;
    public string ExecutionOutcome { get; set; } = string.Empty;
    public bool VersionVerified { get; set; }
    public bool CanRollback { get; set; }
    public string? RollbackVersion { get; set; }
    public string Details { get; set; } = string.Empty;
}

public sealed class PipelineRunResult
{
    public string RunId { get; set; } = Guid.NewGuid().ToString("N");
    public bool DryRun { get; set; }
    public bool Cancelled { get; set; }
    public DateTimeOffset StartedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset CompletedUtc { get; set; } = DateTimeOffset.UtcNow;
    public HealthStatus OverallStatus { get; set; } = HealthStatus.Unknown;
    public List<PipelineStageState> Stages { get; set; } = [];
    public DeviceScanSnapshot PreScanSnapshot { get; set; } = new();
    public DeviceScanSnapshot? PostScanSnapshot { get; set; }
    public MaintenancePlan Plan { get; set; } = new();

    /// <summary>Package managers that gave no answer, so their updates are missing from the plan.</summary>
    public List<CheckRecord> SourcesWithoutAnswer { get; set; } = [];
    public bool SafetyGuardPassed { get; set; } = true;
    public List<string> SafetyWarnings { get; set; } = [];
    public List<PipelineVerificationItem> VerificationItems { get; set; } = [];
    public SnapshotDiff? Diff { get; set; }
    public List<PipelineLogEntry> Logs { get; set; } = [];
}
