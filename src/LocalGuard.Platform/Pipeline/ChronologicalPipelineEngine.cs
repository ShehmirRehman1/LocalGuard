using System.Security.Cryptography;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Pipeline;

public sealed class ChronologicalPipelineEngine
{
    private readonly DeviceScanOrchestrator _orchestrator;
    private readonly IBrokerClient _broker;
    private readonly PackageAdapterRegistry _registry;
    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;

    public ChronologicalPipelineEngine(
        DeviceScanOrchestrator orchestrator,
        IBrokerClient broker,
        PackageAdapterRegistry registry,
        LocalGuardDb db,
        ILocalGuardLogger? logger = null)
    {
        _orchestrator = orchestrator;
        _broker = broker;
        _registry = registry;
        _db = db;
        _logger = logger ?? NullLocalGuardLogger.Instance;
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
        UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Running, "Scanning OS, security posture, hardware, and installed packages...");
        EmitLog(PipelineStageId.Discover, "Info", $"Starting real-time device discovery (OnlineChecks={options.IncludeOnlineChecks})...");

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
            result.Cancelled = true;
            UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Cancelled, "Discovery cancelled.");
            MarkRemainingCancelled(result.Stages, PipelineStageId.Discover, onStageChanged);
            result.CompletedUtc = DateTimeOffset.UtcNow;
            return result;
        }

        result.PreScanSnapshot = preScan;
        result.OverallStatus = preScan.OverallStatus;
        UpdateStage(PipelineStageId.Discover, PipelineStageStatus.Succeeded,
            $"Discovered {preScan.SoftwareInventory.Applications.Count} apps, {preScan.SecurityPosture.Checks.Count} security checks in {preScan.DurationMs} ms.");
        EmitLog(PipelineStageId.Discover, "Info",
            $"Discovery complete: OS={preScan.OsInfo.Edition} {preScan.OsInfo.Version}, Apps={preScan.SoftwareInventory.Applications.Count}, Findings={preScan.Findings.Count}.");

        // 2. CORRELATE
        UpdateStage(PipelineStageId.Correlate, PipelineStageStatus.Running, "Correlating cross-manager overlaps, running locks, and advisories...");
        var overlaps = preScan.SoftwareInventory.Overlaps.Count;
        var locks = preScan.Diagnostics.RunningLockProcesses.Count;
        var advisories = preScan.SecurityPosture.AdvisoryMatches.Count;
        if (overlaps > 0) EmitLog(PipelineStageId.Correlate, "Warn", $"Detected {overlaps} cross-manager or conflicting software overlap(s).");
        if (locks > 0) EmitLog(PipelineStageId.Correlate, "Info", $"Detected {locks} running process(es) that may lock binaries during updates.");
        if (advisories > 0) EmitLog(PipelineStageId.Correlate, "Warn", $"Matched {advisories} EOL/security advisory indicator(s).");

        UpdateStage(PipelineStageId.Correlate,
            overlaps > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            $"{overlaps} overlap(s), {locks} running lock(s), {advisories} advisory match(es).");

        // 3. PLAN
        UpdateStage(PipelineStageId.Plan, PipelineStageStatus.Running, $"Building explainable maintenance plan ({options.Profile})...");
        var plan = UpdatePlanner.BuildPlan(preScan, options.Profile, options.ExcludedPackageIds, _db.GetPinnedPackages(), _db.GetSkippedVersions(), options.OnlySources);
        result.Plan = plan;
        UpdateStage(PipelineStageId.Plan, PipelineStageStatus.Succeeded,
            $"Plan ready: {plan.ApprovedCount} approved, {plan.DeferredCount} deferred, {plan.SkippedCount} skipped.");
        EmitLog(PipelineStageId.Plan, "Info",
            $"Plan built ({plan.Profile}): {plan.ApprovedCount} will update, {plan.DeferredCount} deferred, {plan.SkippedCount} skipped.");

        // 4. SAFEGUARD
        UpdateStage(PipelineStageId.Safeguard, PipelineStageStatus.Running, "Running safety guards (disk space, pending reboot, process locks)...");
        var safetyBlocked = false;

        var primaryVol = preScan.HardwareInfo.Disks.FirstOrDefault(d =>
            !d.IsPhysicalDisk && d.TotalSizeGb > 0 &&
            (d.Name.Contains("C:", StringComparison.OrdinalIgnoreCase) || d.Name == "/"));

        if (primaryVol is not null && primaryVol.FreeSpaceGb < options.MinFreeSystemDriveGb)
        {
            safetyBlocked = true;
            var msg = $"SAFETY GUARD BLOCKED EXECUTION: System drive '{primaryVol.Name}' has only {primaryVol.FreeSpaceGb:F1} GB free (minimum required: {options.MinFreeSystemDriveGb:F1} GB).";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Error", msg);
        }

        if (preScan.OsInfo.PendingReboot)
        {
            var msg = "Pending reboot detected: a restart is recommended before or after runtime upgrades.";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Warn", msg);
        }

        if (preScan.Diagnostics.BrokenEnvVars.Count > 0)
        {
            var msg = $"{preScan.Diagnostics.BrokenEnvVars.Count} sinkhole/offline proxy environment variable(s) detected; network updates may fail.";
            result.SafetyWarnings.Add(msg);
            EmitLog(PipelineStageId.Safeguard, "Warn", msg);
        }

        result.SafetyGuardPassed = !safetyBlocked;

        if (safetyBlocked)
        {
            UpdateStage(PipelineStageId.Safeguard, PipelineStageStatus.Failed, "Blocked by low system disk space safety guard.");
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Skipped, "Skipped because Safeguard blocked execution.");
            UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Skipped, "Skipped because Safeguard blocked execution.");
            UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded, "Safety-blocked report recorded.");
            result.CompletedUtc = DateTimeOffset.UtcNow;
            RecordPipelineAudit(result);
            return result;
        }

        if (options.DryRun)
        {
            foreach (var item in plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate))
            {
                EmitLog(PipelineStageId.Safeguard, "Info", $"[DRY-RUN] Would update [{item.Update.Source}] {item.Update.Name} ({item.Update.CurrentVersion} -> {item.Update.AvailableVersion})");
            }

            UpdateStage(PipelineStageId.Safeguard,
                result.SafetyWarnings.Count > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
                $"Dry-run passed ({result.SafetyWarnings.Count} warning(s)). Zero system changes applied.");
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Skipped, "Skipped in Dry-Run preview mode.");
            UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Skipped, "Skipped in Dry-Run preview mode.");
            result.Diff = preDiff;
            UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded, "Dry-run preview report ready.");
            result.CompletedUtc = DateTimeOffset.UtcNow;
            RecordPipelineAudit(result);
            return result;
        }

        UpdateStage(PipelineStageId.Safeguard,
            result.SafetyWarnings.Count > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            result.SafetyWarnings.Count > 0 ? $"Passed with {result.SafetyWarnings.Count} warning(s)." : "All safety checks passed.");

        // 5. EXECUTE
        UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Running, "Executing approved updates...");
        var approvedItems = plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).ToList();
        var stepKeyByItem = new Dictionary<MaintenancePlanItem, string>(ReferenceEqualityComparer.Instance);
        for (var idx = 0; idx < approvedItems.Count; idx++)
        {
            var approvedItem = approvedItems[idx];
            stepKeyByItem[approvedItem] = $"step-{idx}:{approvedItem.Update.Source}:{approvedItem.Update.Id}";
        }

        var elevatedItems = approvedItems.Where(i => i.Update.SuggestedBrokerAction.HasValue).ToList();
        var userItems = approvedItems.Where(i => !i.Update.SuggestedBrokerAction.HasValue).ToList();

        var execOutcomes = new Dictionary<string, (bool Succeeded, string Details)>(StringComparer.OrdinalIgnoreCase);

        if (elevatedItems.Count > 0)
        {
            var batchSteps = new List<BrokerBatchStep>();
            if (options.CreateRestorePointBeforeChanges &&
                OperatingSystem.IsWindows() &&
                preScan.RecoveryInfo.SystemRestoreEnabled != false)
            {
                batchSteps.Add(new BrokerBatchStep
                {
                    StepId = "restore-point",
                    Action = BrokerActionId.CreateRestorePoint,
                    DisplayName = "Create Pre-Maintenance Restore Point",
                    Reason = "Safety safeguard before elevated updates"
                });
            }

            foreach (var item in elevatedItems)
            {
                batchSteps.Add(new BrokerBatchStep
                {
                    StepId = stepKeyByItem[item],
                    Action = item.Update.SuggestedBrokerAction!.Value,
                    TargetId = item.Update.Id,
                    DisplayName = $"{item.Update.Name} ({item.Update.CurrentVersion} -> {item.Update.AvailableVersion})",
                    Reason = item.Reason
                });
            }

            EmitLog(PipelineStageId.Execute, "Info", $"Requesting ONE elevated session for {batchSteps.Count} step(s)...");

            var batchReq = new BrokerBatchRequest
            {
                SessionToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                Steps = batchSteps
            };

            var batchRes = await _broker.ExecuteBatchAsync(batchReq, evt =>
            {
                var lvl = evt.EventType == "Error" || evt.Succeeded == false ? "Error" : "Output";
                EmitLog(PipelineStageId.Execute, lvl, evt.Message);
            }, cancellationToken).ConfigureAwait(false);

            if (batchRes.Cancelled) result.Cancelled = true;

            foreach (var sr in batchRes.StepResults)
            {
                if (sr.StepId == "restore-point") continue;
                execOutcomes[sr.StepId] = (sr.Succeeded, sr.Summary);
            }

            foreach (var item in elevatedItems)
            {
                var stepKey = stepKeyByItem[item];
                if (!execOutcomes.ContainsKey(stepKey))
                {
                    execOutcomes[stepKey] = (
                        false,
                        batchRes.Cancelled
                            ? "Elevation cancelled before step ran."
                            : "Elevated broker session failed before completing this step.");
                }
            }
        }

        foreach (var item in userItems)
        {
            var key = stepKeyByItem[item];
            if (cancellationToken.IsCancellationRequested)
            {
                result.Cancelled = true;
                execOutcomes[key] = (false, "Cancelled before execution.");
                break;
            }

            var adapter = _registry.FindAdapter(item.Update.Source);
            if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade))
            {
                execOutcomes[key] = (false, $"No upgrade adapter found for '{item.Update.Source}'.");
                EmitLog(PipelineStageId.Execute, "Warn", $"{item.Update.Name}: no upgrade adapter registered.");
                continue;
            }

            EmitLog(PipelineStageId.Execute, "Info", $"Updating [{item.Update.Source}] {item.Update.Name}...");
            var execRes = await adapter.UpgradeAsync(
                item.Update,
                _broker,
                line => EmitLog(PipelineStageId.Execute, "Output", line),
                cancellationToken).ConfigureAwait(false);

            execOutcomes[key] = (execRes.Succeeded, execRes.Summary);
            EmitLog(PipelineStageId.Execute, execRes.Succeeded ? "Info" : "Error", $"{item.Update.Name}: {execRes.Summary}");
        }

        var succeededExec = execOutcomes.Values.Count(v => v.Succeeded);
        var failedExec = execOutcomes.Values.Count(v => !v.Succeeded);

        if (result.Cancelled)
        {
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Cancelled, $"Cancelled ({succeededExec} completed, {failedExec} failed).");
        }
        else if (approvedItems.Count == 0)
        {
            UpdateStage(PipelineStageId.Execute, PipelineStageStatus.Succeeded, "No approved package updates needed execution.");
        }
        else
        {
            UpdateStage(PipelineStageId.Execute,
                failedExec > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
                $"{succeededExec} succeeded, {failedExec} failed.");
        }

        // 6. VERIFY
        UpdateStage(PipelineStageId.Verify, PipelineStageStatus.Running, "Running smoke tests and post-update device verification scan...");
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
            EmitLog(PipelineStageId.Verify, "Warn", $"Post-scan verification note: {ex.Message}");
        }

        foreach (var item in approvedItems)
        {
            var key = stepKeyByItem[item];
            var hasOutcome = execOutcomes.TryGetValue(key, out var outcome);
            var adapter = _registry.FindAdapter(item.Update.Source);
            var smokeOk = adapter is null || await adapter.VerifySmokeAsync(item.Update.Id, CancellationToken.None).ConfigureAwait(false);

            var observedPost = postScan?.SoftwareInventory.Applications
                .FirstOrDefault(a =>
                    a.Source.Equals(item.Update.Source, StringComparison.OrdinalIgnoreCase) &&
                    ((a.PackageId?.Equals(item.Update.Id, StringComparison.OrdinalIgnoreCase) ?? false) ||
                     a.Name.Equals(item.Update.Name, StringComparison.OrdinalIgnoreCase)))
                ?.Version ?? string.Empty;

            var versionChanged = !string.IsNullOrWhiteSpace(observedPost) &&
                                 !observedPost.Equals(item.Update.CurrentVersion, StringComparison.OrdinalIgnoreCase);

            var supportsRollback = adapter?.Capabilities.HasFlag(AdapterCapabilities.Rollback) ?? false;
            var hasValidRollbackVer = IsValidRollbackVersion(item.Update.CurrentVersion);
            var canRollback = supportsRollback &&
                              hasValidRollbackVer &&
                              (!hasOutcome || !outcome.Succeeded || !smokeOk || versionChanged);

            if (supportsRollback && hasValidRollbackVer && hasOutcome && outcome.Succeeded)
            {
                _db.AppendRollbackRecord(new PackageRollbackRecord
                {
                    Source = item.Update.Source,
                    PackageId = item.Update.Id,
                    PackageName = item.Update.Name,
                    PreviousVersion = item.Update.CurrentVersion,
                    NewVersion = string.IsNullOrWhiteSpace(observedPost) ? item.Update.AvailableVersion : observedPost,
                    RolledBack = false,
                    Notes = smokeOk
                        ? "Captured prior to pipeline update; post-update smoke test passed."
                        : "Captured prior to pipeline update; smoke test flagged warning."
                });
            }

            result.VerificationItems.Add(new PipelineVerificationItem
            {
                Name = item.Update.Name,
                Id = item.Update.Id,
                Source = item.Update.Source,
                PreviousVersion = item.Update.CurrentVersion,
                TargetVersion = item.Update.AvailableVersion,
                ObservedPostVersion = string.IsNullOrWhiteSpace(observedPost) ? "(not re-observed)" : observedPost,
                ExecutionOutcome = hasOutcome ? (outcome.Succeeded ? "Succeeded" : "Failed") : "Skipped",
                SmokeTestPassed = smokeOk,
                VersionVerified = versionChanged || (hasOutcome && outcome.Succeeded && observedPost.Equals(item.Update.AvailableVersion, StringComparison.OrdinalIgnoreCase)),
                CanRollback = canRollback,
                RollbackVersion = canRollback ? item.Update.CurrentVersion : null,
                Details = hasOutcome ? outcome.Details : "Not executed"
            });
        }

        var smokeFailures = result.VerificationItems.Count(v => !v.SmokeTestPassed);
        UpdateStage(PipelineStageId.Verify,
            smokeFailures > 0 ? PipelineStageStatus.Warning : PipelineStageStatus.Succeeded,
            $"Verified {result.VerificationItems.Count} item(s); {smokeFailures} smoke test warning(s).");

        // 7. REPORT
        UpdateStage(PipelineStageId.Report, PipelineStageStatus.Running, "Saving chronological pipeline audit record...");
        result.CompletedUtc = DateTimeOffset.UtcNow;
        RecordPipelineAudit(result);
        UpdateStage(PipelineStageId.Report, PipelineStageStatus.Succeeded,
            $"Completed in {(long)(result.CompletedUtc - result.StartedUtc).TotalMilliseconds} ms.");

        return result;
    }

    private static bool IsValidRollbackVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version)) return false;
        var trimmed = version.Trim();
        if (trimmed.Equals("Installed", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("N/A", StringComparison.OrdinalIgnoreCase) ||
            trimmed is "?" or "-")
        {
            return false;
        }
        return trimmed.Any(char.IsAsciiDigit);
    }

    public async Task<(bool Succeeded, string Message)> RollbackPackageAsync(
        PipelineVerificationItem item,
        CancellationToken ct = default)
    {
        if (!item.CanRollback || string.IsNullOrWhiteSpace(item.RollbackVersion))
        {
            return (false, "Rollback target version is unavailable for this item.");
        }

        var adapter = _registry.FindAdapter(item.Source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Rollback))
        {
            return (false, $"Automated rollback is not supported for source '{item.Source}'.");
        }

        var res = await adapter.RollbackAsync(item.Id, item.RollbackVersion, _broker, null, ct).ConfigureAwait(false);
        return (res.Succeeded, res.Summary);
    }

    public async Task<(bool Succeeded, string Message)> RollbackRecordAsync(
        PackageRollbackRecord record,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (!record.CanRollbackNow)
        {
            return (false, record.RolledBack
                ? $"Rollback already applied for {record.PackageName}."
                : "Previous version is unavailable for rollback.");
        }

        var adapter = _registry.FindAdapter(record.Source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Rollback))
        {
            return (false, $"Automated rollback is not supported for source '{record.Source}'.");
        }

        var res = await adapter.RollbackAsync(record.PackageId, record.PreviousVersion, _broker, null, ct).ConfigureAwait(false);
        if (res.Succeeded)
        {
            _db.MarkRollbackApplied(record.Id, $"Rolled back to {record.PreviousVersion}: {res.Summary}");
        }

        _db.AppendAudit(new AuditRecord
        {
            Source = "Rollback",
            Action = $"Rollback_{record.Source}",
            Target = $"{record.PackageId}@{record.PreviousVersion}",
            Reason = "User triggered 1-click persistent package rollback",
            PrivilegeLevel = adapter.Capabilities.HasFlag(AdapterCapabilities.RequiresElevation) ? "Elevated" : "StandardUser",
            Result = res.Succeeded ? "Succeeded" : "Failed",
            VerificationStatus = res.Succeeded ? "Verified" : "Failed",
            Details = SecretRedactor.Redact(res.Summary)
        });

        return (res.Succeeded, res.Summary);
    }

    private void RecordPipelineAudit(PipelineRunResult result)
    {
        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Source = "Pipeline",
            Action = result.DryRun ? "ChronologicalPipelineDryRun" : "ChronologicalPipelineRun",
            Target = result.PreScanSnapshot.MachineName,
            Reason = $"Profile={result.Plan.Profile}; SafetyPassed={result.SafetyGuardPassed}",
            PrivilegeLevel = "LeastPrivilegeSingleBatch",
            Result = result.Cancelled ? "Cancelled" : $"Status={result.OverallStatus}; Verified={result.VerificationItems.Count}",
            VerificationStatus = result.SafetyGuardPassed ? "Verified" : "BlockedBySafetyGuard",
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
            st.Summary = "Cancelled.";
            onStageChanged?.Invoke(st);
        }
    }
}
