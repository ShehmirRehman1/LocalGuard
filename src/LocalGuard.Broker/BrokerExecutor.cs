using LocalGuard.Core.Models;

namespace LocalGuard.Broker;

/// <summary>Checks a request, then runs its steps in order and reports each one.</summary>
public static class BrokerExecutor
{
    public static Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct = default) => ExecuteAsync(request, RunAsync, ct);

    internal static async Task<BrokerResult> ExecuteAsync(BrokerRequest request, Func<BrokerBatchStep, Action<string>?, CancellationToken, Task<BrokerResult>> run, CancellationToken ct)
    {
        var (isValid, error) = BrokerRequestRules.ValidateRequest(request);
        if (!isValid)
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 2,
                Summary = error ?? "Invalid broker request.",
                RedactedOutput = error ?? "Invalid broker request."
            };
        }

        return await run(new BrokerBatchStep { Action = request.Action, TargetId = request.TargetId, TargetVersion = request.TargetVersion, InstallerType = request.InstallerType }, null, ct).ConfigureAwait(false);
    }

    /// <summary>Runs one checked action. This is the only place that decides who does the work.</summary>
    private static async Task<BrokerResult> RunAsync(BrokerBatchStep step, Action<string>? onLine, CancellationToken ct)
    {
        if (WindowsCleanup.Handles(step.Action)) return await WindowsCleanup.RunAsync(step.Action, onLine, ct).ConfigureAwait(false);
        if (ProgramFolderActions.Handles(step.Action)) return ProgramFolderActions.Run(step.Action, step.TargetId!);
        if (NetworkActions.Handles(step.Action)) return await NetworkActions.RunAsync(step.Action, step.TargetId, ct).ConfigureAwait(false);
        if (FirewallRuleActions.Handles(step.Action)) return await FirewallRuleActions.RunAsync(step.Action, step.TargetId!, ct).ConfigureAwait(false);

        var (file, args, extraEnv, osSupported, err) = BrokerCommands.ResolveCommand(step.Action, step.TargetId, step.TargetVersion, step.InstallerType);
        if (osSupported && file is not null) return await AllowlistedProcess.RunAllowlistedProcessAsync(file, args, step.Action, extraEnv, onLine, ct).ConfigureAwait(false);
        return new BrokerResult
        {
            Succeeded = false,
            ExitCode = 3,
            Summary = err ?? $"Action '{step.Action}' is not supported on this operating system.",
            RedactedOutput = err ?? string.Empty
        };
    }

    public static Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? emit, CancellationToken ct = default) =>
        ExecuteBatchAsync(request, emit, RunAsync, ct);

    internal static async Task<BrokerBatchResult> ExecuteBatchAsync(
        BrokerBatchRequest request,
        Action<BrokerStreamEvent>? emit,
        Func<BrokerBatchStep, Action<string>?, CancellationToken, Task<BrokerResult>> run,
        CancellationToken ct)
    {
        var batchResult = new BrokerBatchResult();

        var (valid, validationErr) = BrokerRequestRules.ValidateBatch(request);
        if (!valid)
        {
            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "Error",
                Message = validationErr ?? "Batch validation failed.",
                ExitCode = 2,
                Succeeded = false
            });
            batchResult.Succeeded = false;
            batchResult.FailedCount = request.Steps.Count;
            return batchResult;
        }

        foreach (var step in request.Steps)
        {
            if (ct.IsCancellationRequested)
            {
                batchResult.Cancelled = true;
                emit?.Invoke(new BrokerStreamEvent
                {
                    EventType = "Error",
                    StepId = step.StepId,
                    Message = $"Cancelled before running {step.DisplayName}.",
                    Succeeded = false
                });
                break;
            }

            var label = string.IsNullOrWhiteSpace(step.DisplayName)
                ? $"{step.Action} {step.TargetId}".Trim()
                : step.DisplayName;

            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "StepStarted",
                StepId = step.StepId,
                Message = $"Starting {label}..."
            });

            var stepRes = await run(step, line => emit?.Invoke(new BrokerStreamEvent { EventType = "OutputLine", StepId = step.StepId, Message = line }), ct).ConfigureAwait(false);

            batchResult.StepResults.Add(new BrokerStepResult
            {
                StepId = step.StepId,
                Action = step.Action,
                TargetId = step.TargetId,
                Succeeded = stepRes.Succeeded,
                ExitCode = stepRes.ExitCode,
                Summary = stepRes.Summary,
                RedactedOutput = stepRes.RedactedOutput
            });

            if (stepRes.Succeeded) batchResult.CompletedCount++;
            else batchResult.FailedCount++;

            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "StepCompleted",
                StepId = step.StepId,
                Message = stepRes.Summary,
                ExitCode = stepRes.ExitCode,
                Succeeded = stepRes.Succeeded
            });

            if (ct.IsCancellationRequested)
            {
                batchResult.Cancelled = true;
                break;
            }
        }

        batchResult.Succeeded = !batchResult.Cancelled && batchResult.FailedCount == 0;
        emit?.Invoke(new BrokerStreamEvent
        {
            EventType = "BatchCompleted",
            Message = $"Batch finished: {batchResult.CompletedCount} succeeded, {batchResult.FailedCount} failed{(batchResult.Cancelled ? " (cancelled)" : "")}.",
            Succeeded = batchResult.Succeeded,
            ExitCode = batchResult.Succeeded ? 0 : 1
        });

        return batchResult;
    }
}
