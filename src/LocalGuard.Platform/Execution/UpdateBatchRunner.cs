using LocalGuard.Core.Logging;
using System.Security.Cryptography;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Execution;

/// <summary>
/// The single place where approved updates are applied. The Updates page, the Pipeline page, the CLI, and scheduled
/// runs all go through here so that restore points, cancellation, and partial results behave identically.
/// </summary>
public sealed class UpdateBatchRunner(IBrokerClient broker, PackageAdapterRegistry registry, IOpenApps openApps)
{
    private const string RestorePointStepId = "restore-point";

    public async Task<UpdateBatchResult> RunAsync(
        IEnumerable<MaintenancePlanItem> approvedItems,
        bool createRestorePoint,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct,
        bool closeOpenApps = false)
    {
        ArgumentNullException.ThrowIfNull(approvedItems);

        var results = approvedItems
            .Select((item, i) => new UpdateItemResult(item, registry.FindAdapter(item.Update.Source), i + 1))
            .ToList();
        var startedUtc = DateTimeOffset.UtcNow;
        foreach (var result in results)
        {
            result.BatchStartedUtc = startedUtc;
            if (result.Update.InstallFolder is { } folder) result.ProgramsBefore = ProgramFiles.FindWhole(folder);
        }

        var closed = new List<(UpdateItemResult Result, OpenApp App)>();
        try
        {
            var ready = closeOpenApps ? await CloseOpenAppsAsync(results, closed, onProgress, onLog, ct).ConfigureAwait(false) : results;
            return await RunReadyAsync(results, ready, createRestorePoint, onProgress, onLog, ct).ConfigureAwait(false);
        }
        finally
        {
            ReopenApps(closed, onLog);
        }
    }

    /// <summary>Returns the updates that can run. Apps that stay open keep their old version for now.</summary>
    private async Task<List<UpdateItemResult>> CloseOpenAppsAsync(
        List<UpdateItemResult> results,
        List<(UpdateItemResult Result, OpenApp App)> closed,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct)
    {
        var ready = new List<UpdateItemResult>();
        foreach (var result in results)
        {
            var open = result.Update.InstallFolder is { } folder && !ct.IsCancellationRequested ? openApps.Find(folder) : [];
            var visible = open.Where(a => a.IsVisible).OrderByDescending(a => a.HasWindow).ToList();
            if (visible.Count == 0)
            {
                ready.Add(result);
                continue;
            }

            Report(onProgress, result, results.Count, "Closing", $"Asking {result.Update.Name} to close. If it shows a question, please answer it.");
            onLog?.Invoke("Info", $"Asking {result.Update.Name} to close...");
            var hasClosed = false;
            try
            {
                hasClosed = await openApps.CloseAsync(visible, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Quiet: the updates that did not start are recorded as stopped
            }

            // An app that only hid its window is shown again too
            closed.AddRange(visible.DistinctBy(a => a.ProgramFile, StringComparer.OrdinalIgnoreCase).Where(a => hasClosed || !IsOpenAsBefore(result, a)).Select(a => (result, a)));
            if (hasClosed)
            {
                ready.Add(result);
                continue;
            }

            if (ct.IsCancellationRequested) continue;
            result.Outcome = UpdateOutcome.Skipped;
            result.Details = $"{result.Update.Name} is still open, so it was not updated. Close it yourself, also as a small icon next to the clock, then update it again.";
            onLog?.Invoke("Warn", result.Details);
            Report(onProgress, result, results.Count, "Skipped", result.Details);
        }

        return ready;
    }

    private bool IsOpenAsBefore(UpdateItemResult result, OpenApp before) => openApps.Find(result.Update.InstallFolder!)
        .Any(a => (a.HasWindow || !before.HasWindow) && a.ProgramFile.Equals(before.ProgramFile, StringComparison.OrdinalIgnoreCase));

    private void ReopenApps(List<(UpdateItemResult Result, OpenApp App)> closed, Action<string, string>? onLog)
    {
        foreach (var (result, app) in closed)
        {
            // Some installers open the app themselves
            if (IsOpenAsBefore(result, app)) continue;
            var outcome = result.Open(openApps, app);
            if (outcome == OpenOutcome.Opened) onLog?.Invoke("Info", $"Opened {result.Update.Name} again.");
            if (outcome != OpenOutcome.Failed) continue;

            result.Details = $"{result.Details} {result.Update.Name} could not be opened again. Please open it yourself.".Trim();
            onLog?.Invoke("Warn", result.Details);
        }
    }

    private async Task<UpdateBatchResult> RunReadyAsync(
        List<UpdateItemResult> results,
        List<UpdateItemResult> ready,
        bool createRestorePoint,
        Action<BatchProgressEvent>? onProgress,
        Action<string, string>? onLog,
        CancellationToken ct)
    {
        // WinGet cannot be started for a moment while it replaces itself, so its own update comes after all others
        ready = [.. ready.OrderBy(r => r.Update.Id.Equals("Microsoft.AppInstaller", StringComparison.OrdinalIgnoreCase))];
        var elevated = ready.Where(r => r.Update.SuggestedBrokerAction.HasValue).ToList();
        var standard = ready.Where(r => !r.Update.SuggestedBrokerAction.HasValue).ToList();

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
        string? missingStepDetails = null;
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
            if (batch.FailureReason is { } reason) missingStepDetails = SecretRedactor.Redact(reason);
            foreach (var step in batch.StepResults)
            {
                completed[step.StepId] = (step.Succeeded, SecretRedactor.Redact(step.Summary));
                if (!byStep.TryGetValue(step.StepId, out var result)) continue;
                result.NeedsRestart = step.Succeeded && InstallerExitCodes.NeedsRestart(step.ExitCode);
                result.FoundNothingToUpdate = InstallerExitCodes.NothingToUpdate(step.ExitCode);
            }
        }
        catch (OperationCanceledException)
        {
            // Quiet: each update records below that it was stopped
            cancelled = true;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "The administrator part of the updates failed", ex);
            missingStepDetails = SecretRedactor.Redact($"The administrator part stopped with an error: {ex.Message}");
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
            result.Details = result.Started && cancelled
                ? "Cancelled while this update was running."
                : missingStepDetails ?? (cancelled ? "Stopped before this update started." : "The administrator helper ended before this update.");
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
            result.NeedsRestart = res.Succeeded && InstallerExitCodes.NeedsRestart(res.ExitCode);
            result.FoundNothingToUpdate = InstallerExitCodes.NothingToUpdate(res.ExitCode);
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
