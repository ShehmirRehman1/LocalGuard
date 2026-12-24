using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Uninstall;

namespace LocalGuard.App.ViewModels;

public sealed partial class InstalledAppRow(InstalledApplication app, Action onChosen) : ObservableObject
{
    public InstalledApplication App { get; } = app;

    [ObservableProperty] private bool _isChosen;

    partial void OnIsChosenChanged(bool value) => onChosen();
}

/// <summary>Uninstalling several apps after one question, one after the other.</summary>
public sealed partial class ApplicationsViewModel
{
    private Action? _stopUninstalling;

    [ObservableProperty] private bool _hasChosenApps;
    [ObservableProperty] private string _uninstallChosenLabel = ButtonNames.UninstallTicked;

    internal bool IsWaitingForUninstaller => _stopUninstalling is not null;

    /// <summary>Stops waiting for an uninstaller and starts no further one. The open uninstaller itself is not ended, because that could leave half an app.</summary>
    internal void StopUninstalling() => _stopUninstalling?.Invoke();

    private void CountChosenApps()
    {
        var count = _rows.Count(r => r.IsChosen);
        HasChosenApps = count > 0 && _uninstaller is not null;
        UninstallChosenLabel = count > 0 ? $"{ButtonNames.UninstallTicked} ({count})" : ButtonNames.UninstallTicked;
    }

    [RelayCommand]
    private async Task UninstallChosenAsync()
    {
        var chosen = _rows.Where(r => r.IsChosen).Select(r => r.App).ToList();
        if (_uninstaller is null || chosen.Count == 0 || !_tryAcquireBusy()) return;
        UninstallPlan plan;
        try
        {
            _setShellStatus("Looking for the uninstallers…");
            plan = await Task.Run(() => _uninstaller.PlanAsync(chosen));
        }
        finally
        {
            _releaseBusy();
        }

        if (plan.Steps.Count == 0)
        {
            Notify($"LocalGuard cannot uninstall this here: {string.Join(", ", plan.NotPossible)}. Use Windows Settings → Installed apps.", ToastSeverity.Warning);
            return;
        }

        if (!await ConfirmAsync(ManySpec(plan)))
        {
            Notify("Nothing was uninstalled.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            await RunPlanAsync(plan.Steps);
        }
        finally
        {
            _releaseBusy();
        }
    }

    private async Task RunPlanAsync(IReadOnlyList<UninstallStep> steps)
    {
        var problems = new List<string>();
        var removed = new List<RemovableApp>();
        var done = 0;
        using var stop = new CancellationTokenSource();
        _stopUninstalling = stop.Cancel;
        try
        {
            foreach (var (index, step) in steps.Index())
            {
                _setShellStatus($"{(step.ShowsWindow ? $"The uninstaller of {step.Name} is open. Follow its window" : $"Uninstalling {step.Name}")} ({index + 1} of {steps.Count})…");
                var (outcome, message) = await UninstallOneAsync(step, stop.Token);
                if (outcome == UninstallOutcome.Removed)
                {
                    done++;
                    if (step.Entry is not null) removed.Add(step.Entry);
                    continue;
                }

                problems.Add(message);
                if (outcome != UninstallOutcome.StillRunning && !stop.IsCancellationRequested) continue;

                // Two uninstallers at once can damage each other's work
                problems.AddRange(steps.Skip(index + 1).Select(s => $"{s.Name} was not started."));
                break;
            }
        }
        finally
        {
            _stopUninstalling = null;
        }

        if (done > 0) await _refreshScan();
        await ShowLeftoversAsync(removed);
        Notify(problems.Count == 0 ? $"{done} {(done == 1 ? "app" : "apps")} uninstalled." : $"{done} of {steps.Count} uninstalled. {string.Join(' ', problems)}", problems.Count == 0 ? ToastSeverity.Success : ToastSeverity.Warning);
    }

    private async Task<(UninstallOutcome Outcome, string Message)> UninstallOneAsync(UninstallStep step, CancellationToken ct)
    {
        try
        {
            if (step.OwnFolder is { } folder && !await _executor.CloseAppAsync(folder, ct)) return (UninstallOutcome.StillInstalled, $"{step.Name} is still open, so it was not uninstalled.");
            if (step.Command is not null)
            {
                var result = await _uninstaller!.UninstallAsync(step.Entry!, step.Command, ct);
                return (result.Outcome, result.Message);
            }

            var (succeeded, summary) = await RunPackageAsync(step.App, step.Entry);
            return (succeeded ? UninstallOutcome.Removed : UninstallOutcome.StillInstalled, summary);
        }
        catch (OperationCanceledException)
        {
            // Quiet: canceled while the app was asked to close, and the message says so
            return (UninstallOutcome.Cancelled, $"{step.Name} was not uninstalled, because you canceled.");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Applications", "An app could not be uninstalled", ex);
            return (UninstallOutcome.StillInstalled, $"{step.Name} could not be uninstalled: {ex.Message}");
        }
    }

    private static ActionConfirmationSpec ManySpec(UninstallPlan plan)
    {
        var names = plan.Steps.Select(s => s.ShowsWindow ? $"• {s.Name} (shows its own window)" : $"• {s.Name}");
        var notPossible = plan.NotPossible.Count == 0 ? string.Empty : $"\nNot possible here: {string.Join(", ", plan.NotPossible)}.";
        return new ActionConfirmationSpec
        {
            Title = plan.Steps.Count == 1 ? $"Uninstall {plan.Steps[0].Name}" : $"Uninstall {plan.Steps.Count} Apps",
            Target = "With the uninstallers that came with the apps, one after the other",
            Safety = SafetyClassification.Destructive,
            WhatChanges = $"{string.Join('\n', names)}\nTheir uninstallers run without questions where that is possible and use the maker's standard answers. That can include deleting the settings of an app. To answer the questions yourself, uninstall that app on its own.{notPossible}",
            WhatStaysUntouched = "All other apps. An app that is open is asked to close first, and if it stays open, it is not uninstalled.",
            ElevationNote = "Windows may ask for Admin permission for each app.",
            AdminPromptNote = "Windows asks for each app on its own and names its maker, if the maker signed the uninstaller. If you choose No, only that app stays.",
            UndoNote = "Cannot be undone here. Install an app again to get it back.",
            ConfirmVerb = plan.Steps.Count == 1 ? "Uninstall" : $"Uninstall {plan.Steps.Count} Apps",
            IsDestructive = true
        };
    }
}
