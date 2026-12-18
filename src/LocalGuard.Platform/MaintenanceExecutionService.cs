using System.Security.Cryptography;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform;

public sealed record BatchProgressEvent(
    int CurrentIndex,
    int TotalCount,
    string PackageName,
    string Source,
    string State,
    string Detail);

public sealed class MaintenanceExecutionService
{
    private readonly IBrokerClient _broker;
    private readonly PackageAdapterRegistry _registry;
    private readonly LocalGuardDb _db;

    public MaintenanceExecutionService(IBrokerClient broker, PackageAdapterRegistry registry, LocalGuardDb db)
    {
        ArgumentNullException.ThrowIfNull(broker);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(db);
        _broker = broker;
        _registry = registry;
        _db = db;
    }

    public Task<BatchExecutionReport> ExecutePlanAsync(MaintenancePlan plan, CancellationToken ct = default) =>
        ExecutePlanAsync(plan, null, ct);

    public async Task<BatchExecutionReport> ExecutePlanAsync(
        MaintenancePlan plan,
        Action<BatchProgressEvent>? onProgress,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);

        var report = new BatchExecutionReport { StartedUtc = DateTimeOffset.UtcNow };
        var cancelled = false;
        var unverifiedCount = 0;

        var deferredItems = plan.Items.Where(i => i.Disposition == PlanItemDisposition.DeferredByLock).OrderBy(i => i.Order).ToList();
        var skippedItems = plan.Items.Where(i => i.Disposition is not (PlanItemDisposition.WillUpdate or PlanItemDisposition.DeferredByLock)).OrderBy(i => i.Order).ToList();
        var approvedItems = plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).OrderBy(i => i.Order).ToList();
        var totalApproved = approvedItems.Count;

        try
        {
            foreach (var item in deferredItems)
            {
                report.DeferredCount++;
                report.Items.Add(new BatchExecutionItem
                {
                    Name = item.Update.Name,
                    Id = item.Update.Id,
                    Source = item.Update.Source,
                    Outcome = "Deferred",
                    Details = item.Reason
                });
                onProgress?.Invoke(new BatchProgressEvent(0, totalApproved, item.Update.Name, item.Update.Source, "Deferred", item.Reason));
            }

            foreach (var item in skippedItems)
            {
                report.SkippedCount++;
                report.Items.Add(new BatchExecutionItem
                {
                    Name = item.Update.Name,
                    Id = item.Update.Id,
                    Source = item.Update.Source,
                    Outcome = "Skipped",
                    Details = item.Reason
                });
            }

            var elevatedItems = new List<(MaintenancePlanItem Item, IPackageManagerAdapter Adapter, string StepId, int Index)>();
            var userItems = new List<(MaintenancePlanItem Item, IPackageManagerAdapter Adapter, int Index)>();

            for (var idx = 0; idx < approvedItems.Count; idx++)
            {
                var item = approvedItems[idx];
                var adapter = _registry.FindAdapter(item.Update.Source);
                if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade))
                {
                    report.SkippedCount++;
                    var skipReason = $"No automated upgrade adapter registered for '{item.Update.Source}'.";
                    report.Items.Add(new BatchExecutionItem
                    {
                        Name = item.Update.Name,
                        Id = item.Update.Id,
                        Source = item.Update.Source,
                        Outcome = "Skipped",
                        Details = skipReason
                    });
                    onProgress?.Invoke(new BatchProgressEvent(idx + 1, totalApproved, item.Update.Name, item.Update.Source, "Skipped", skipReason));
                    continue;
                }

                if (item.Update.SuggestedBrokerAction.HasValue)
                {
                    elevatedItems.Add((item, adapter, $"step-{idx}:{item.Update.Source}:{item.Update.Id}", idx + 1));
                }
                else
                {
                    userItems.Add((item, adapter, idx + 1));
                }
            }

            // Execute all elevated broker items in ONE single-UAC batch session
            if (elevatedItems.Count > 0 && !ct.IsCancellationRequested)
            {
                var stepLookup = elevatedItems.ToDictionary(x => x.StepId, StringComparer.OrdinalIgnoreCase);
                var completedSteps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                var batchReq = new BrokerBatchRequest
                {
                    SessionToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                    Steps = elevatedItems.Select(x => new BrokerBatchStep
                    {
                        StepId = x.StepId,
                        Action = x.Item.Update.SuggestedBrokerAction!.Value,
                        TargetId = x.Item.Update.Id,
                        DisplayName = $"{x.Item.Update.Name} ({x.Item.Update.CurrentVersion} -> {x.Item.Update.AvailableVersion})",
                        Reason = x.Item.Reason
                    }).ToList()
                };

                onProgress?.Invoke(new BatchProgressEvent(1, totalApproved, "Elevated Batch", "Broker", "Starting", $"Running {elevatedItems.Count} elevated update(s) in a single Administrator session..."));

                BrokerBatchResult batchRes;
                try
                {
                    batchRes = await _broker.ExecuteBatchAsync(batchReq, evt =>
                    {
                        if (!string.IsNullOrWhiteSpace(evt.StepId) && stepLookup.TryGetValue(evt.StepId, out var matched))
                        {
                            var state = string.Equals(evt.EventType, "StepStarted", StringComparison.OrdinalIgnoreCase)
                                ? "Starting"
                                : evt.Succeeded == true ? "Succeeded" : "Failed";
                            if (state is "Succeeded" or "Failed") completedSteps.Add(evt.StepId);
                            onProgress?.Invoke(new BatchProgressEvent(
                                matched.Index,
                                totalApproved,
                                matched.Item.Update.Name,
                                matched.Item.Update.Source,
                                state,
                                SecretRedactor.Redact(evt.Message)));
                        }
                    }, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                    batchRes = new BrokerBatchResult { Cancelled = true, Succeeded = false, FailedCount = elevatedItems.Count };
                }
                catch (Exception ex)
                {
                    batchRes = new BrokerBatchResult
                    {
                        Succeeded = false,
                        FailedCount = elevatedItems.Count,
                        StepResults = elevatedItems.Select(x => new BrokerStepResult
                        {
                            StepId = x.StepId,
                            Succeeded = false,
                            Summary = $"Elevated batch failed: {ex.Message}"
                        }).ToList()
                    };
                }

                if (batchRes.Cancelled) cancelled = true;
                var resultByStep = batchRes.StepResults.ToDictionary(sr => sr.StepId, StringComparer.OrdinalIgnoreCase);

                foreach (var (item, adapter, stepId, index) in elevatedItems)
                {
                    resultByStep.TryGetValue(stepId, out var stepRes);
                    var succeeded = stepRes?.Succeeded ?? false;
                    var details = SecretRedactor.Redact(
                        stepRes?.Summary ?? (cancelled
                            ? "Elevation cancelled before step ran."
                            : "Elevated broker session failed before completing this step."));

                    var verified = false;
                    if (succeeded && !cancelled)
                    {
                        (verified, cancelled) = await VerifyAndRecordRollbackAsync(item.Update, adapter, unverified => { if (unverified) unverifiedCount++; }, ct).ConfigureAwait(false);
                    }

                    report.Items.Add(new BatchExecutionItem
                    {
                        Name = item.Update.Name,
                        Id = item.Update.Id,
                        Source = item.Update.Source,
                        Outcome = succeeded ? "Succeeded" : "Failed",
                        Verified = verified,
                        Details = details
                    });

                    if (succeeded) report.SucceededCount++;
                    else report.FailedCount++;

                    if (!completedSteps.Contains(stepId))
                    {
                        onProgress?.Invoke(new BatchProgressEvent(
                            index,
                            totalApproved,
                            item.Update.Name,
                            item.Update.Source,
                            succeeded ? "Succeeded" : "Failed",
                            details));
                    }
                }
            }

            // Execute standard-user scope updates cleanly in-process
            foreach (var (item, adapter, index) in userItems)
            {
                if (ct.IsCancellationRequested)
                {
                    cancelled = true;
                    break;
                }

                onProgress?.Invoke(new BatchProgressEvent(
                    index,
                    totalApproved,
                    item.Update.Name,
                    item.Update.Source,
                    "Starting",
                    $"Upgrading {item.Update.CurrentVersion} → {item.Update.AvailableVersion}..."));

                AdapterExecutionResult execRes;
                try
                {
                    execRes = await adapter.UpgradeAsync(item.Update, _broker, null, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                    break;
                }
                catch (Exception ex)
                {
                    execRes = new AdapterExecutionResult
                    {
                        Succeeded = false,
                        ExitCode = 1,
                        Summary = $"Unhandled adapter error: {ex.Message}"
                    };
                }

                var verified = false;
                if (execRes.Succeeded)
                {
                    (verified, cancelled) = await VerifyAndRecordRollbackAsync(item.Update, adapter, unverified => { if (unverified) unverifiedCount++; }, ct).ConfigureAwait(false);
                }

                var summary = SecretRedactor.Redact(execRes.Summary);
                report.Items.Add(new BatchExecutionItem
                {
                    Name = item.Update.Name,
                    Id = item.Update.Id,
                    Source = item.Update.Source,
                    Outcome = execRes.Succeeded ? "Succeeded" : "Failed",
                    Verified = verified,
                    Details = summary
                });

                if (execRes.Succeeded) report.SucceededCount++;
                else report.FailedCount++;

                onProgress?.Invoke(new BatchProgressEvent(
                    index,
                    totalApproved,
                    item.Update.Name,
                    item.Update.Source,
                    execRes.Succeeded ? "Succeeded" : "Failed",
                    summary));

                if (cancelled) break;
            }
        }
        finally
        {
            report.CompletedUtc = DateTimeOffset.UtcNow;

            var verificationStatus = cancelled
                ? "Cancelled"
                : report.FailedCount > 0
                    ? "PartialFailure"
                    : report.SucceededCount == 0
                        ? "NoChanges"
                        : unverifiedCount > 0
                            ? "Unverified"
                            : "Verified";

            _db.AppendAudit(new AuditRecord
            {
                Source = "MaintenanceExecution",
                Action = "ApplyUpdatePlan",
                Target = $"{plan.Profile} ({plan.ApprovedCount} approved)",
                Reason = "User executed maintenance update plan",
                PrivilegeLevel = "MixedStandardAndBroker",
                Result = $"Succeeded={report.SucceededCount}; Failed={report.FailedCount}; Deferred={report.DeferredCount}; Skipped={report.SkippedCount}{(cancelled ? "; Cancelled=True" : string.Empty)}",
                VerificationStatus = verificationStatus
            });
        }

        return report;
    }

    public async Task<BatchExecutionItem> UpgradeSingleItemAsync(PendingUpdateItem item, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(item);

        if (item.IsBlockedByRunningProcess)
        {
            return new BatchExecutionItem
            {
                Name = item.Name,
                Id = item.Id,
                Source = item.Source,
                Outcome = "Deferred",
                Details = item.BlockingReason ?? "Blocked by running process."
            };
        }

        var adapter = _registry.FindAdapter(item.Source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade))
        {
            return new BatchExecutionItem
            {
                Name = item.Name,
                Id = item.Id,
                Source = item.Source,
                Outcome = "Skipped",
                Details = $"No automated upgrade adapter registered for '{item.Source}'."
            };
        }

        AdapterExecutionResult execRes;
        var cancelled = false;
        try
        {
            execRes = await adapter.UpgradeAsync(item, _broker, null, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            cancelled = true;
            execRes = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1223,
                Summary = $"Upgrade of '{item.Name}' was cancelled."
            };
        }
        catch (Exception ex)
        {
            execRes = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1,
                Summary = $"Unhandled adapter error: {ex.Message}"
            };
        }

        var verified = false;
        if (execRes.Succeeded && !cancelled)
        {
            try
            {
                verified = await adapter.VerifySmokeAsync(item.Id, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                verified = false;
                cancelled = true;
            }
            catch
            {
                verified = false;
            }

            if (adapter.Capabilities.HasFlag(AdapterCapabilities.Rollback) &&
                !string.IsNullOrWhiteSpace(item.CurrentVersion) &&
                !item.CurrentVersion.Equals("Installed", StringComparison.OrdinalIgnoreCase))
            {
                _db.AppendRollbackRecord(new PackageRollbackRecord
                {
                    Source = item.Source,
                    PackageId = item.Id,
                    PackageName = item.Name,
                    PreviousVersion = item.CurrentVersion,
                    NewVersion = item.AvailableVersion,
                    RolledBack = false,
                    Notes = verified
                        ? "Captured during single-item upgrade; smoke check passed."
                        : "Captured during single-item upgrade; smoke check incomplete."
                });
            }
        }

        var outcome = cancelled
            ? "Cancelled"
            : execRes.Succeeded ? "Succeeded" : "Failed";

        var redactedSummary = SecretRedactor.Redact(execRes.Summary);
        _db.AppendAudit(new AuditRecord
        {
            Source = "MaintenanceExecution",
            Action = $"Upgrade_{adapter.Id}",
            Target = SecretRedactor.Redact(item.Id),
            Reason = $"User triggered single-item upgrade ({item.CurrentVersion} -> {item.AvailableVersion})",
            PrivilegeLevel = adapter.Capabilities.HasFlag(AdapterCapabilities.RequiresElevation) ? "Elevated" : "StandardUser",
            Result = outcome,
            VerificationStatus = execRes.Succeeded
                ? (verified ? "Verified" : "Unverified")
                : (cancelled ? "Cancelled" : "Failed"),
            Details = redactedSummary
        });

        return new BatchExecutionItem
        {
            Name = item.Name,
            Id = item.Id,
            Source = item.Source,
            Outcome = outcome,
            Verified = verified,
            Details = redactedSummary
        };
    }

    public async Task<AdapterExecutionResult> UninstallPackageAsync(
        string source,
        string packageId,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(packageId))
        {
            return new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 2,
                Summary = "Source and PackageId are required for uninstall."
            };
        }

        var adapter = _registry.FindAdapter(source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Uninstall))
        {
            return new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1,
                Summary = $"Uninstall is not supported for '{source}'."
            };
        }

        AdapterExecutionResult res;
        try
        {
            res = await adapter.UninstallAsync(packageId, _broker, null, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            res = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1223,
                Summary = $"Uninstall of '{packageId}' was cancelled."
            };
        }
        catch (Exception ex)
        {
            res = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1,
                Summary = $"Uninstall error: {ex.Message}"
            };
        }

        _db.AppendAudit(new AuditRecord
        {
            Source = "MaintenanceExecution",
            Action = $"Uninstall_{adapter.Id}",
            Target = SecretRedactor.Redact(packageId),
            Reason = "User triggered package uninstall",
            PrivilegeLevel = adapter.Capabilities.HasFlag(AdapterCapabilities.RequiresElevation) ? "Elevated" : "StandardUser",
            Result = res.Succeeded ? "Succeeded" : "Failed",
            VerificationStatus = res.Succeeded ? "Completed" : "Failed",
            Details = SecretRedactor.Redact(res.Summary)
        });
        return res;
    }

    private async Task<(bool Verified, bool Cancelled)> VerifyAndRecordRollbackAsync(
        PendingUpdateItem item,
        IPackageManagerAdapter adapter,
        Action<bool> onUnverified,
        CancellationToken ct)
    {
        var verified = false;
        var cancelled = false;
        try
        {
            verified = await adapter.VerifySmokeAsync(item.Id, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            verified = false;
            cancelled = true;
        }
        catch
        {
            verified = false;
        }

        if (!verified)
        {
            onUnverified(true);
        }

        if (adapter.Capabilities.HasFlag(AdapterCapabilities.Rollback) &&
            !string.IsNullOrWhiteSpace(item.CurrentVersion) &&
            !item.CurrentVersion.Equals("Installed", StringComparison.OrdinalIgnoreCase))
        {
            _db.AppendRollbackRecord(new PackageRollbackRecord
            {
                Source = item.Source,
                PackageId = item.Id,
                PackageName = item.Name,
                PreviousVersion = item.CurrentVersion,
                NewVersion = item.AvailableVersion,
                RolledBack = false,
                Notes = verified
                    ? "Captured during update plan execution; smoke check passed."
                    : "Captured during update plan execution; smoke check incomplete."
            });
        }

        return (verified, cancelled);
    }
}
