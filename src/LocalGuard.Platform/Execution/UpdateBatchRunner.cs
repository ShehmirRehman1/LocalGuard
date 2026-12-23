using LocalGuard.Core.Logging;
using System.Security.Cryptography;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Execution;

/// <summary>
/// The single place where approved updates are applied. The Updates page, the Pipeline page, the CLI, and scheduled
/// runs all go through here so that restore points, cancellation, and partial results behave identically.
/// </summary>
public sealed class UpdateBatchRunner(IBrokerClient broker, PackageAdapterRegistry registry)
{
    private const string RestorePointStepId = "restore-point";

    public async Task<UpdateBatchResult> RunAsync(
        IEnumerable<MaintenancePlanItem> approvedItems,
        bool createRestorePoint,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(approvedItems);

        var results = approvedItems
            .Select((item, i) => new UpdateItemResult(item, registry.FindAdapter(item.Update.Source), i + 1))
            .ToList();
        var elevated = results.Where(r => r.Update.SuggestedBrokerAction.HasValue).ToList();
        var standard = results.Where(r => !r.Update.SuggestedBrokerAction.HasValue).ToList();

        var cancelled = false;
        string? restorePointWarning = null;

        if (elevated.Count > 0 && !ct.IsCancellationRequested)
        {
            (cancelled, restorePointWarning) = await RunElevatedAsync(elevated, results.Count, createRestorePoint, onProgress, onLog, ct).ConfigureAwait(false);
        }

        foreach (var result in standard)
        {
            if (ct.IsCancellationRequested) break;
            await RunStandardAsync(result, results.Count, onProgress, onLog, ct).ConfigureAwait(false);
        }

        return new UpdateBatchResult(results, cancelled || ct.IsCancellationRequested, restorePointWarning);
    }

    private async Task<(bool Cancelled, string? RestorePointWarning)> RunElevatedAsync(
        List<UpdateItemResult> elevated,
        int total,
        bool createRestorePoint,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct)
    {
        var byStep = elevated.ToDictionary(r => $"step-{r.Index}:{r.Update.Source}:{r.Update.Id}", StringComparer.OrdinalIgnoreCase);
        var steps = byStep.Select(kv => new BrokerBatchStep
        {
            StepId = kv.Key,
            Action = kv.Value.Update.SuggestedBrokerAction!.Value,
            TargetId = kv.Value.Update.Id,
            DisplayName = $"{kv.Value.Update.Name} ({kv.Value.Update.CurrentVersion} -> {kv.Value.Update.AvailableVersion})",
            Reason = kv.Value.Item.Reason
        }).ToList();

        if (createRestorePoint)
        {
            steps.Insert(0, new BrokerBatchStep
            {
                StepId = RestorePointStepId,
                Action = BrokerActionId.CreateRestorePoint,
                DisplayName = "Create Pre-Maintenance Restore Point",
                Reason = "Safety safeguard before elevated updates"
            });
        }

        var completed = new Dictionary<string, (bool Succeeded, string Summary)>(StringComparer.OrdinalIgnoreCase);

        void OnBrokerEvent(BrokerStreamEvent evt)
        {
            var message = SecretRedactor.Redact(evt.Message);
            onLog?.Invoke(evt.EventType == "Error" || evt.Succeeded == false ? "Error" : "Output", message);
            if (evt.StepId is null) return;

            var isCompleted = string.Equals(evt.EventType, "StepCompleted", StringComparison.OrdinalIgnoreCase);
            if (isCompleted) completed[evt.StepId] = (evt.Succeeded == true, message);
            if (!byStep.TryGetValue(evt.StepId, out var result)) return;

            if (string.Equals(evt.EventType, "StepStarted", StringComparison.OrdinalIgnoreCase))
            {
                result.Started = true;
                Report(onProgress, result, total, "Starting", message);
            }
            else if (isCompleted)
            {
                Report(onProgress, result, total, evt.Succeeded == true ? "Succeeded" : "Failed", message);
            }
        }

        onLog?.Invoke("Info", $"Requesting ONE elevated session for {steps.Count} step(s)...");
        onProgress?.Invoke(new BatchProgressEvent(1, total, "Elevated Batch", "Broker", "Starting",
            $"Running {elevated.Count} elevated update(s) in a single Administrator session..."));

        var cancelled = false;
        var missingStepDetails = "Elevated broker session failed before completing this step.";
        try
        {
            var batch = await broker.ExecuteBatchAsync(
                new BrokerBatchRequest
                {
                    SessionToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                    Steps = steps
                },
                OnBrokerEvent,
                ct).ConfigureAwait(false);

            cancelled = batch.Cancelled;
            foreach (var step in batch.StepResults) completed[step.StepId] = (step.Succeeded, SecretRedactor.Redact(step.Summary));
        }
        catch (OperationCanceledException)
        {
            // Quiet: each update records below that it was stopped
            cancelled = true;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "The administrator part of the updates failed", ex);
            missingStepDetails = SecretRedactor.Redact($"Elevated batch failed: {ex.Message}");
            onLog?.Invoke("Error", missingStepDetails);
        }

        foreach (var (stepId, result) in byStep)
        {
            if (completed.TryGetValue(stepId, out var done))
            {
                result.Started = true;
                result.Outcome = done.Succeeded ? UpdateOutcome.Succeeded : UpdateOutcome.Failed;
                result.Details = done.Summary;
                continue;
            }

            result.Outcome = cancelled ? UpdateOutcome.Cancelled : UpdateOutcome.Failed;
            result.Details = !cancelled
                ? missingStepDetails
                : result.Started
                    ? "Cancelled while this update was running."
                    : "Elevation cancelled before step ran.";
            Report(onProgress, result, total, result.Outcome.ToString(), result.Details);
        }

        var restorePointWarning = createRestorePoint && !(completed.TryGetValue(RestorePointStepId, out var rp) && rp.Succeeded) && elevated.Any(r => r.Started)
            ? "Windows could not create a restore point before these updates."
            : null;
        if (restorePointWarning is not null) onLog?.Invoke("Warn", restorePointWarning);
        return (cancelled, restorePointWarning);
    }

    private async Task RunStandardAsync(
        UpdateItemResult result,
        int total,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct)
    {
        var update = result.Update;
        if (result.Adapter is null || !result.Adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade))
        {
            result.Outcome = UpdateOutcome.Skipped;
            result.Details = $"No automated upgrade adapter registered for '{update.Source}'.";
            onLog?.Invoke("Warn", $"{update.Name}: {result.Details}");
            Report(onProgress, result, total, "Skipped", result.Details);
            return;
        }

        onLog?.Invoke("Info", $"Updating [{update.Source}] {update.Name}...");
        Report(onProgress, result, total, "Starting", $"Upgrading {update.CurrentVersion} → {update.AvailableVersion}...");
        result.Started = true;

        try
        {
            var res = await result.Adapter.UpgradeAsync(update, broker, line => onLog?.Invoke("Output", line), ct).ConfigureAwait(false);
            result.Outcome = res.Succeeded ? UpdateOutcome.Succeeded : UpdateOutcome.Failed;
            result.Details = SecretRedactor.Redact(res.Summary);
        }
        catch (OperationCanceledException)
        {
            // Quiet: the result is recorded below
            result.Outcome = UpdateOutcome.Cancelled;
            result.Details = "Cancelled while this update was running.";
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "An update stopped with an error", ex);
            result.Outcome = UpdateOutcome.Failed;
            result.Details = SecretRedactor.Redact($"Unhandled adapter error: {ex.Message}");
        }

        onLog?.Invoke(result.Outcome == UpdateOutcome.Failed ? "Error" : "Info", $"{update.Name}: {result.Details}");
        Report(onProgress, result, total, result.Outcome.ToString(), result.Details);
    }

    private static void Report(Action<BatchProgressEvent>? onProgress, UpdateItemResult result, int total, string state, string detail) =>
        onProgress?.Invoke(new BatchProgressEvent(result.Index, total, result.Update.Name, result.Update.Source, state, detail));
}
