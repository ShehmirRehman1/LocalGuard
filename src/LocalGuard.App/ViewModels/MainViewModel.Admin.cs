using LocalGuard.App.Pages;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>Asking the person first, and the actions of the administrator helper.</summary>
public sealed partial class MainViewModel
{
    private Task<bool> ExecuteBrokerAndRescanAsync(BrokerActionId action, string? targetId, string reason) =>
        ExecuteBrokerWithVersionAndRescanAsync(action, targetId, targetVersion: null, reason);

    /// <summary>Without a window nobody can agree, so nothing happens then.</summary>
    internal Task<bool> ConfirmAsync(Question spec)
    {
        if (Ask is { } ask) return ask(spec);
        NotifyToast("LocalGuard could not show its question, so nothing was changed.", ToastSeverity.Warning);
        return Task.FromResult(false);
    }

    private Task<bool> ExecuteBrokerWithVersionAndRescanAsync(BrokerActionId action, string? targetId, string? targetVersion, string reason) =>
        ExecuteBrokerInternalAsync(action, targetId, targetVersion, reason).ContinueWith(t => t.Result.Succeeded, TaskScheduler.Default);

    internal Task<BrokerResult> ExecuteBrokerWithResultAsync(BrokerActionId action, string? targetId, string reason) =>
        ExecuteBrokerInternalAsync(action, targetId, targetVersion: null, reason);

    private async Task<BrokerResult> ExecuteBrokerInternalAsync(BrokerActionId action, string? targetId, string? targetVersion, string reason)
    {
        if (Volatile.Read(ref _busyGate) != 0)
        {
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = "Another operation is currently running." };
        }

        var spec = Question.For(action, targetId, reason);
        // Every one of these makes Windows ask for permission, so each is explained first
        if (!await ConfirmAsync(spec))
        {
            NotifyToast("Nothing was changed.", ToastSeverity.Info);
            return new BrokerResult { Succeeded = false, ExitCode = 1223, Summary = "Canceled by user." };
        }

        if (!TryAcquireBusy())
        {
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = "Another operation is currently running." };
        }

        ActiveOperationText = $"{spec.Title.TrimEnd('?')}…";
        try
        {
            var step = new BrokerBatchStep { Action = action, TargetId = targetId, TargetVersion = targetVersion, DisplayName = spec.Title.TrimEnd('?'), Reason = reason };
            var batch = await _broker.ExecuteBatchAsync(new BrokerBatchRequest { Steps = [step] }, null, CancellationToken.None);
            var result = batch.StepResults is [var only]
                ? new BrokerResult { Succeeded = only.Succeeded, ExitCode = only.ExitCode, Summary = only.Summary, RedactedOutput = only.RedactedOutput }
                : new BrokerResult { Succeeded = false, ExitCode = -1, Summary = batch.FailureReason ?? "The administrator helper gave no answer." };

            if (result.Succeeded)
            {
                if (action == BrokerActionId.CollectPrivilegedHardwareProbe)
                {
                    var probeJson = PrivilegedProbeApplier.ExtractJsonPayload(result.RedactedOutput);
                    if (!string.IsNullOrWhiteSpace(probeJson))
                    {
                        _db.SavePrivilegedHardwareProbe(probeJson);
                    }
                }
                await RefreshScanAsync();
                NotifyToast(string.IsNullOrWhiteSpace(result.Summary) ? $"{ActionNames.Of(action.ToString())}." : result.Summary, ToastSeverity.Success);
            }
            else
            {
                var friendly = BrokerErrorTranslator.ToUserMessage(action, result.Summary);
                NotifyToast(friendly, result.Summary == BrokerClient.PermissionRefused ? ToastSeverity.Warning : ToastSeverity.Error);
            }

            Activity.ReloadHistory();
            return result;
        }
        catch (Exception ex)
        {
            _logger.Error("Broker", $"Broker action {action} failed", ex);
            var friendly = BrokerErrorTranslator.ToUserMessage(action, ex.Message);
            NotifyToast(friendly, ToastSeverity.Error);
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = friendly };
        }
        finally
        {
            ReleaseBusy();
        }
    }

    /// <summary>The signed-in person may restart the PC, so the administrator helper is not needed.</summary>
    internal async Task RestartPcAsync()
    {
        if (Volatile.Read(ref _busyGate) != 0)
        {
            NotifyToast("Something is still running. Restart when it is done.", ToastSeverity.Warning);
            return;
        }

        if (!await ConfirmAsync(new Question
            {
                Title = "Restart the PC now?", WhatChanges = "Windows closes all apps and starts again. Save your open work first.", Stays = "Everything that is saved.",
                Permission = "No permission needed.", Undo = "An app with unsaved work can hold the restart up, and you can then cancel it.", Verb = ButtonNames.RestartPc
            })) return;
        var problem = RestartWindows();
        _db.AppendAudit(new AuditRecord { Source = "Home", Action = "RestartPc", Target = "This PC", Reason = "The person clicked Restart", Result = problem is null ? "Succeeded" : "Failed", Details = problem ?? string.Empty });
        Activity.ReloadHistory();
        if (problem is not null) NotifyToast($"The PC was not restarted: {problem}", ToastSeverity.Error);
    }

    private async Task<ProcessRunResult> RunInstallerAsync(string file, IReadOnlyList<string> arguments, int timeoutMs, CancellationToken ct)
    {
        if (!TryAcquireBusy()) return new ProcessRunResult(false, -1, string.Empty, "Another operation is currently running.", false);
        try
        {
            return await ProcessRunner.RunAsync(file, arguments, timeoutMs, ct);
        }
        finally
        {
            ReleaseBusy();
        }
    }

    private async Task<BrokerBatchResult> ExecuteBrokerBatchCoreAsync(BrokerBatchRequest batchRequest, Action<BrokerStreamEvent>? onProgress, CancellationToken ct)
    {
        if (!TryAcquireBusy())
        {
            return new BrokerBatchResult { Succeeded = false, FailedCount = batchRequest.Steps.Count, FailureReason = "Another operation is running." };
        }

        ActiveOperationText = $"Doing {Words.Count(batchRequest.Steps.Count, "step")} as administrator…";
        try
        {
            var result = await _broker.ExecuteBatchAsync(batchRequest, onProgress, ct);
            Activity.ReloadHistory();
            return result;
        }
        finally
        {
            ReleaseBusy();
        }
    }
}
