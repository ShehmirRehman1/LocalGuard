using LocalGuard.Core.Models;

namespace LocalGuard.Broker;

/// <summary>Checks a request, then runs its steps in order and reports each one.</summary>
public static class BrokerExecutor
{
    public static async Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct = default)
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

        if (WindowsCleanup.Handles(request.Action)) return await WindowsCleanup.RunAsync(request.Action, null, ct).ConfigureAwait(false);

        if (ProgramFolderActions.Handles(request.Action)) return ProgramFolderActions.Run(request.Action, request.TargetId!);
        if (FirewallRuleActions.Handles(request.Action)) return await FirewallRuleActions.RunAsync(request.Action, request.TargetId!, ct).ConfigureAwait(false);

        var (file, args, extraEnv, osSupported, err) = BrokerCommands.ResolveCommand(request.Action, request.TargetId, request.TargetVersion, request.InstallerType);
        if (!osSupported || file is null)
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 3,
                Summary = err ?? $"Action '{request.Action}' is not supported on this operating system.",
                RedactedOutput = err ?? string.Empty
            };
        }

        return await AllowlistedProcess.RunAllowlistedProcessAsync(file, args, request.Action, extraEnv, null, ct).ConfigureAwait(false);
    }

    public static async Task<BrokerBatchResult> ExecuteBatchAsync(
        BrokerBatchRequest request,
        Action<BrokerStreamEvent>? emit,
        CancellationToken ct = default)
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

            BrokerResult stepRes;
            if (WindowsCleanup.Handles(step.Action))
            {
                stepRes = await WindowsCleanup.RunAsync(
                    step.Action,
                    line => emit?.Invoke(new BrokerStreamEvent
                    {
                        EventType = "OutputLine",
                        StepId = step.StepId,
                        Message = line
                    }),
                    ct).ConfigureAwait(false);
            }
            else if (ProgramFolderActions.Handles(step.Action))
            {
                stepRes = ProgramFolderActions.Run(step.Action, step.TargetId!);
            }
            else if (FirewallRuleActions.Handles(step.Action))
            {
                stepRes = await FirewallRuleActions.RunAsync(step.Action, step.TargetId!, ct).ConfigureAwait(false);
            }
            else
            {
                var (file, args, extraEnv, osSupported, err) = BrokerCommands.ResolveCommand(step.Action, step.TargetId, step.TargetVersion, step.InstallerType);
                if (!osSupported || file is null)
                {
                    stepRes = new BrokerResult
                    {
                        Succeeded = false,
                        ExitCode = 3,
                        Summary = err ?? $"Action '{step.Action}' is not supported on this operating system.",
                        RedactedOutput = err ?? string.Empty
                    };
                }
                else
                {
                    stepRes = await AllowlistedProcess.RunAllowlistedProcessAsync(
                        file,
                        args,
                        step.Action,
                        extraEnv,
                        line => emit?.Invoke(new BrokerStreamEvent
                        {
                            EventType = "OutputLine",
                            StepId = step.StepId,
                            Message = line
                        }),
                        ct).ConfigureAwait(false);
                }
            }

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
