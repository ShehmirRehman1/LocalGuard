using System.Globalization;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Pipeline;

public sealed class ChronologicalPipelineEngine
{
    private readonly DeviceScanOrchestrator _orchestrator;
    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;
    private readonly UpdateBatchRunner _runner;
    private readonly UpdateAftercare _aftercare;
    private readonly PackageRollback _rollback;

    public ChronologicalPipelineEngine(
        DeviceScanOrchestrator orchestrator,
        IBrokerClient broker,
        PackageAdapterRegistry registry,
        LocalGuardDb db,
        ILocalGuardLogger? logger = null)
    {
        _orchestrator = orchestrator;
        _db = db;
        _logger = logger ?? NullLocalGuardLogger.Instance;
        var openApps = new OpenApps(_logger);
        _runner = new UpdateBatchRunner(broker, registry, openApps);
        _rollback = new PackageRollback(broker, registry, db);
        _aftercare = new UpdateAftercare(
            new UpdateStartCheck(openApps, new WindowsCrashRecords(_logger), UpdateStartCheck.DefaultWatch),
            new UpdateVerifier(db, _logger, openApps),
            _rollback,
            db);
    }

    public async Task<PipelineRunResult> RunAsync(
        PipelineOptions options,
        Action<PipelineStageState>? onStageChanged = null,
        Action<PipelineLogEntry>? onLog = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        var result = new PipelineRunResult
        {
            DryRun = options.DryRun,
            StartedUtc = DateTimeOffset.UtcNow,
            Stages = CreateInitialStages()
        };

        void EmitLog(PipelineStageId stage, string level, string message)
        {
            var redacted = SecretRedactor.Redact(message);
            var entry = new PipelineLogEntry
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                Stage = stage,
                Level = level,
                Message = redacted
            };
            result.Logs.Add(entry);
            onLog?.Invoke(entry);
            if (level == "Error") _logger.Error($"Pipeline.{stage}", redacted);
            else if (level == "Warn") _logger.Warn($"Pipeline.{stage}", redacted);
        }

        PipelineStageState GetStage(PipelineStageId id) => result.Stages.First(s => s.Stage == id);

        void UpdateStage(PipelineStageId id, PipelineStageStatus status, string summary)
        {
            var st = GetStage(id);
            if (status == PipelineStageStatus.Running)
            {
                st.StartedUtc = DateTimeOffset.UtcNow;
            }
            else if (st.StartedUtc.HasValue && status != PipelineStageStatus.Pending)
            {
                st.CompletedUtc = DateTimeOffset.UtcNow;
                st.DurationMs = (long)(st.CompletedUtc.Value - st.StartedUtc.Value).TotalMilliseconds;
            }
            st.Status = status;
            st.Summary = summary;
            onStageChanged?.Invoke(new PipelineStageState
            {
                Stage = st.Stage,
                Title = st.Title,
                Status = st.Status,
                StartedUtc = st.StartedUtc,
                CompletedUtc = st.CompletedUtc,
                DurationMs = st.DurationMs,
                Summary = st.Summary
            });
        }

        // 1. DISCOVER
        UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Running, "Looking at this PC…");
        EmitLog(PipelineStageId.Discover, "Info", options.IncludeOnlineChecks ? "Looking at this PC and asking for updates." : "Looking at this PC, without the internet.");

        DeviceScanSnapshot preScan;
        SnapshotDiff? preDiff;
        try
        {
            (preScan, preDiff) = await _orchestrator.RunScanAsync(
                options.IncludeOnlineChecks,
                options.MaxSnapshotsRetained,
                onProgress: null,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Quiet: the run is recorded as stopped
            result.Cancelled = true;
            UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Cancelled, "Stopped.");
            MarkRemainingCancelled(result.Stages, PipelineStageId.Discover, onStageChanged);
            result.CompletedUtc = DateTimeOffset.UtcNow;
            return result;
        }

        result.PreScanSnapshot = preScan;
        result.OverallStatus = preScan.OverallStatus;
        UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Succeeded,
            $"{Words.Count(preScan.SoftwareInventory.Apps().Count, "app")} and {Words.Count(preScan.SecurityPosture.Checks.Count, "security setting")} looked at.");
        EmitLog(PipelineStageId.Discover, "Info", $"{Words.Count(preScan.SoftwareInventory.Apps().Count, "app")} and {Words.Count(preScan.Findings.Count, "problem")} found.");

        // 2. CORRELATE
        UpdateStage(PipelineStageId.Correlate, PipelineStageStatus.Running, "Looking for doubles, open programs and known vulnerabilities…");
        var overlaps = preScan.SoftwareInventory.Overlaps.Count;
        var locks = preScan.Diagnostics.RunningLockProcesses.Count;
        var advisories = preScan.SecurityPosture.AdvisoryMatches.Count;
        if (overlaps > 0) EmitLog(PipelineStageId.Correlate, "Warn", $"{Words.Count(overlaps, "app is", "apps are")} installed twice.");
        if (locks > 0) EmitLog(PipelineStageId.Correlate, "Info", $"{Words.Count(locks, "open program")} can block updates.");
        if (advisories > 0) EmitLog(PipelineStageId.Correlate, "Warn", $"{Words.Count(advisories, "known vulnerability")} found.");

        UpdateStage(PipelineStageId.Correlate,
            overlaps > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            $"Installed twice: {overlaps}. Open programs in the way: {locks}. Known vulnerabilities: {advisories}.");

        // 3. PLAN
        UpdateStage(PipelineStageId.Plan, PipelineStageStatus.Running, "Choosing the updates…");
        var plan = UpdatePlanner.BuildPlan(preScan, options.Choices, options.ExcludedPackageIds, _db.GetPinnedPackages(), _db.GetSkippedVersions(), options.OnlySources, _db.GetUpdateHoldRules(), options.OnlySources.Count > 0 ? [] : _db.GetUpdateSourcesLeftOut());
        result.Plan = plan;
        UpdateStage(PipelineStageId.Plan, PipelineStageStatus.Succeeded,
            $"{Words.Count(plan.ApprovedCount, "update")} chosen, {plan.DeferredCount} waiting for an open program, {plan.SkippedCount} left out.");
        EmitLog(PipelineStageId.Plan, "Info",
            $"Chosen: {plan.Choices}. {Words.Count(plan.ApprovedCount, "update")} to install, {plan.DeferredCount} waiting for an open program, {plan.SkippedCount} left out.");
        result.SourcesWithoutAnswer = preScan.Coverage.UpdateSourcesWithoutAnswer(options.OnlySources);
        foreach (var source in result.SourcesWithoutAnswer) EmitLog(PipelineStageId.Plan, "Warn", $"{source.Title} could not be checked, so they are missing here. {source.Reason}");

        // 4. SAFEGUARD
        UpdateStage(PipelineStageId.Safeguard, PipelineStageStatus.Running, "Checking free space and waiting restarts…");
        var safetyBlocked = false;

        var primaryVol = preScan.HardwareInfo.Disks.FirstOrDefault(d =>
            !d.IsPhysicalDisk && d.TotalSizeGb > 0 &&
            (OperatingSystem.IsWindows() ? d.Name.Contains(SystemDrive, StringComparison.OrdinalIgnoreCase) : d.Name == "/"));

        if (primaryVol is not null && primaryVol.FreeSpaceGb < options.MinFreeSystemDriveGb)
        {
            safetyBlocked = true;
            var msg = string.Create(CultureInfo.InvariantCulture, $"Nothing was updated: the system drive has only {primaryVol.FreeSpaceGb:F1} GB free, and updates need at least {options.MinFreeSystemDriveGb:F1} GB.");
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Error", msg);
        }

        if (primaryVol is null)
        {
            const string msg = "The free space on the system drive could not be read, so nobody knows whether the updates fit.";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Warn", msg);
        }

        if (preScan.OsInfo.PendingReboot == true)
        {
            var msg = "A restart is waiting. Some updates only work after it.";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Warn", msg);
        }

        if (preScan.Diagnostics.BrokenEnvVars.Count > 0)
        {
            var msg = $"{Words.Count(preScan.Diagnostics.BrokenEnvVars.Count, "setting keeps", "settings keep")} some tools from the internet, so their updates can fail.";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Warn", msg);
        }

        result.SafetyGuardPassed = !safetyBlocked;

        if (safetyBlocked)
        {
            UpdateStage(PipelineStageId.Safeguard, PipelineStageStatus.Failed, "Not enough free space on the system drive.");
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Skipped, "Left out, because the PC was not ready.");
            UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Skipped, "Left out, because the PC was not ready.");
            UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded, "The reason is written down.");
            result.CompletedUtc = DateTimeOffset.UtcNow;
            RecordPipelineAudit(result, "BlockedBySafetyGuard");
            return result;
        }

        if (options.DryRun)
        {
            foreach (var item in plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate))
            {
                EmitLog(PipelineStageId.Safeguard, "Info", $"Would update [{item.Update.Source}] {item.Update.Name} ({item.Update.CurrentVersion} -> {item.Update.AvailableVersion})");
            }

            UpdateStage(PipelineStageId.Safeguard,
                result.SafetyWarnings.Count > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
                $"Only tried out, with {Words.Count(result.SafetyWarnings.Count, "warning")}. Nothing was changed.");
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Skipped, "Left out, because this was only a try.");
            UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Skipped, "Left out, because this was only a try.");
            result.Diff = preDiff;
            UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded, "The result of the try is written down.");
            result.CompletedUtc = DateTimeOffset.UtcNow;
            RecordPipelineAudit(result, "DryRun");
            return result;
        }

        UpdateStage(PipelineStageId.Safeguard,
            result.SafetyWarnings.Count > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            result.SafetyWarnings.Count > 0 ? $"Safe to go on, with {Words.Count(result.SafetyWarnings.Count, "warning")}." : "The PC is ready.");

        // 5. EXECUTE
        UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Running, "Installing the updates…");
        var approvedItems = plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).ToList();
        var createRestorePoint = options.CreateRestorePointBeforeChanges &&
                                 OperatingSystem.IsWindows() &&
                                 preScan.RecoveryInfo.SystemRestoreEnabled != false;
        var batch = await _runner.RunAsync(
            approvedItems,
            createRestorePoint,
            onProgress: null,
            (level, message) => EmitLog(PipelineStageId.Execute, level, message),
            cancellationToken).ConfigureAwait(false);
        if (batch.RestorePointWarning is not null) result.SafetyWarnings.Add(batch.RestorePointWarning);
        result.Cancelled = batch.Cancelled;

        var succeededExec = batch.Items.Count(i => i.Outcome == UpdateOutcome.Succeeded);
        var failedExec = batch.Items.Count(i => i.Outcome == UpdateOutcome.Failed);

        if (result.Cancelled)
        {
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Cancelled, $"Stopped. {succeededExec} installed, {failedExec} failed.");
        }
        else if (approvedItems.Count == 0)
        {
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Succeeded, "Nothing had to be installed.");
        }
        else
        {
            UpdateStage(PipelineStageId.Execute,
                failedExec > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
                $"{succeededExec} installed, {failedExec} failed.");
        }

        // 6. VERIFY
        UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Running, "Looking whether the new versions are here and start…");
        DeviceScanSnapshot? postScan = null;
        try
        {
            var (scanned, diff) = await _orchestrator.RunScanAsync(
                includeOnlineChecks: false,
                options.MaxSnapshotsRetained,
                onProgress: null,
                cancellationToken: CancellationToken.None).ConfigureAwait(false);
            postScan = scanned;
            result.PostScanSnapshot = postScan;
            result.Diff = diff;
            result.OverallStatus = postScan.OverallStatus;
        }
        catch (Exception ex)
        {
            _logger.Error("Pipeline", "The scan after the updates failed, so their result is checked without it", ex);
            EmitLog(PipelineStageId.Verify, "Warn", $"The scan after the updates failed: {ex.Message}");
        }

        await _aftercare.RunAsync(
            batch.Items,
            openToTest: !options.Unattended && _db.GetOpenToTestAfterUpdates(),
            _db.GetGoBackWhenBroken(),
            mayAskForAdmin: !options.Unattended,
            () => Task.FromResult<IReadOnlyList<InstalledApplication>?>(postScan?.SoftwareInventory.Applications)).ConfigureAwait(false);
        foreach (var item in batch.Items.Where(i => i.StartProblem is not null)) EmitLog(PipelineStageId.Verify, "Error", item.Details);
        result.VerificationItems.AddRange(batch.Items.Select(ToVerificationItem));

        var verifiedCount = batch.Items.Count(i => i.Verified);
        var unverifiedCount = succeededExec - verifiedCount;
        UpdateStage(PipelineStageId.Verify,
            unverifiedCount > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            $"{Words.Count(verifiedCount, "update")} confirmed, {unverifiedCount} not confirmed.");

        // 7. REPORT
        UpdateStage(PipelineStageId.Report, PipelineStageStatus.Running, "Writing down what was done…");
        result.CompletedUtc = DateTimeOffset.UtcNow;
        RecordPipelineAudit(result, UpdateVerifier.SummarizeStatus(batch));
        UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded, "What was done is written down.");

        return result;
    }

    private static readonly string SystemDrive = OperatingSystem.IsWindows() ? Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\') : "/";

    private static PipelineVerificationItem ToVerificationItem(UpdateItemResult result)
    {
        var update = result.Update;
        var observed = result.ObservedVersion;
        // A failed update may leave a damaged install, so reinstalling the previous version stays available for it
        var nothingToUndo = result.Outcome != UpdateOutcome.Failed && !string.IsNullOrWhiteSpace(observed) && observed.Equals(update.CurrentVersion, StringComparison.OrdinalIgnoreCase);
        var canRollback = result.Started && !nothingToUndo && !result.WentBack &&
                          (result.Adapter?.Capabilities.HasFlag(AdapterCapabilities.Rollback) ?? false) &&
                          UpdateVerifier.IsRollbackVersion(update.CurrentVersion);
        return new PipelineVerificationItem
        {
            Name = update.Name,
            Id = update.Id,
            Source = update.Source,
            PreviousVersion = update.CurrentVersion,
            TargetVersion = update.AvailableVersion,
            ObservedPostVersion = string.IsNullOrWhiteSpace(observed) ? "unknown" : observed,
            ExecutionOutcome = result.Outcome.ToString(),
            VersionVerified = result.Verified,
            CanRollback = canRollback,
            RollbackVersion = canRollback ? update.CurrentVersion : null,
            Details = result.Details
        };
    }

    public Task<(bool Succeeded, string Message)> RollbackRecordAsync(PackageRollbackRecord record, CancellationToken ct = default) =>
        _rollback.RunAsync(record, "Chosen in LocalGuard", ct);

    private void RecordPipelineAudit(PipelineRunResult result, string verificationStatus)
    {
        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Source = "Pipeline",
            Action = result.DryRun ? "ChronologicalPipelineDryRun" : "ChronologicalPipelineRun",
            Target = "This PC",
            Reason = $"Chosen: {result.Plan.Choices}. {(result.SafetyGuardPassed ? "The PC was ready for updates." : "The PC was not ready for updates.")}",
            PrivilegeLevel = "LeastPrivilegeSingleBatch",
            Result = result.Cancelled ? "Cancelled" : $"{result.VerificationItems.Count(v => v.VersionVerified)} of {result.VerificationItems.Count} new versions are proven",
            VerificationStatus = verificationStatus,
            Details = string.Join(" | ", result.Stages.Select(s => $"{s.Stage}={s.Status}"))
        });
    }

    public static List<PipelineStageState> CreateInitialStages() =>
    [
        new() { Stage = PipelineStageId.Discover, Title = "1. Discover" },
        new() { Stage = PipelineStageId.Correlate, Title = "2. Correlate" },
        new() { Stage = PipelineStageId.Plan, Title = "3. Plan" },
        new() { Stage = PipelineStageId.Safeguard, Title = "4. Safeguard" },
        new() { Stage = PipelineStageId.Execute, Title = "5. Execute" },
        new() { Stage = PipelineStageId.Verify, Title = "6. Verify" },
        new() { Stage = PipelineStageId.Report, Title = "7. Report" }
    ];

    private static void MarkRemainingCancelled(
        List<PipelineStageState> stages,
        PipelineStageId afterStage,
        Action<PipelineStageState>? onStageChanged)
    {
        foreach (var st in stages.Where(s => s.Stage > afterStage))
        {
            st.Status = PipelineStageStatus.Cancelled;
            st.Summary = "Stopped.";
            onStageChanged?.Invoke(st);
        }
    }
}
