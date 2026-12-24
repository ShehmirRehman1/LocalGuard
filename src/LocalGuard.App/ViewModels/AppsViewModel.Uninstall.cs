using LocalGuard.App.Converters;
using LocalGuard.App.Pages;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Uninstall;

namespace LocalGuard.App.ViewModels;

/// <summary>Uninstalling: through a package manager, or with the uninstaller that came with the app. Then a look at what stayed.</summary>
public sealed partial class AppsViewModel
{
    private const string WindowsList = "WindowsRegistry";
    private Action? _stopUninstalling;

    internal bool IsWaitingForUninstaller => _stopUninstalling is not null;

    /// <summary>Stops waiting for an uninstaller and starts no further one. The open uninstaller itself is not ended, because that could leave half an app.</summary>
    internal void StopUninstalling() => _stopUninstalling?.Invoke();

    public bool CanUninstall(InstalledApp app) => app.App.Source.Equals(WindowsList, StringComparison.OrdinalIgnoreCase) ||
        (_registry.FindAdapter(app.App.Source) is { } manager && manager.Capabilities.HasFlag(AdapterCapabilities.Uninstall));

    public async Task UninstallAsync(string key)
    {
        if (Find(key)?.App is not { } app) return;
        var entry = _uninstaller is null ? null : await Task.Run(() => _uninstaller.FindEntryAsync(app));
        var command = UninstallService.OwnUninstaller(app, entry);
        if (_uninstaller is not null && command is null && app.Source.Equals(WindowsList, StringComparison.OrdinalIgnoreCase))
        {
            await OpenWindowsAppsAsync(app);
            return;
        }

        if (!await _shell.Confirm(command is null ? PackageSpec(app) : MakerSpec(app, command)) || !_shell.TryBegin()) return;
        _doing[key] = "Uninstalling";
        try
        {
            _shell.Say(command is null ? $"Uninstalling {app.Name}…" : $"The uninstaller of {app.Name} is open. Follow its window…");
            var (succeeded, summary) = command is not null ? await RunMakerAsync(entry!, command) : await RunPackageAsync(app, entry);
            _shell.Notify(summary, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            _shell.HistoryChanged();
            if (!succeeded) return;
            await _shell.Rescan();
            if (entry is not null) await LookForLeftoversAsync([entry]);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Apps", "An app could not be uninstalled", ex);
            _shell.Notify($"{app.Name} could not be uninstalled: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _doing.Clear();
            Tell();
            _shell.End();
        }
    }

    private async Task<(bool, string)> RunMakerAsync(RemovableApp entry, ProgramCommand command)
    {
        using var stop = new CancellationTokenSource();
        _stopUninstalling = stop.Cancel;
        try
        {
            var result = await _uninstaller!.UninstallAsync(entry, command, stop.Token);
            return (result.Outcome == UninstallOutcome.Removed, result.Message);
        }
        finally
        {
            _stopUninstalling = null;
        }
    }

    private async Task<(bool, string)> RunPackageAsync(InstalledApplication app, RemovableApp? entry)
    {
        var id = string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId;
        var result = await _executor.UninstallPackageAsync(app.Source, id, ct => _uninstaller?.FindUninstallProblemAsync(app, entry, ct) ?? Task.FromResult<string?>(null));
        return (result.Succeeded, result.Summary);
    }

    private async Task LookForLeftoversAsync(List<RemovableApp> removed)
    {
        if (removed.Count == 0 || await Leftovers.LookForAsync(removed, Scan?.SoftwareInventory.Applications ?? []) == 0) return;
        _shell.OpenPage(AppsPages.LeftoversPath);
    }

    /// <summary>Several apps after one question, one after the other.</summary>
    public async Task UninstallManyAsync(IReadOnlyList<string> keys)
    {
        var chosen = keys.Select(Find).OfType<InstalledApp>().Select(a => a.App).ToList();
        if (_uninstaller is null || chosen.Count == 0 || !_shell.TryBegin()) return;
        UninstallPlan plan;
        try
        {
            _shell.Say("Looking for the uninstallers…");
            plan = await Task.Run(() => _uninstaller.PlanAsync(chosen));
        }
        finally
        {
            _shell.End();
        }

        if (plan.Steps.Count == 0)
        {
            _shell.Notify($"LocalGuard cannot uninstall this: {string.Join(", ", plan.NotPossible)}. Use Windows Settings → Installed apps.", ToastSeverity.Warning);
            return;
        }

        if (!await _shell.Confirm(ManySpec(plan)) || !_shell.TryBegin()) return;
        try
        {
            await RunPlanAsync(plan.Steps);
        }
        finally
        {
            _doing.Clear();
            Tell();
            _shell.End();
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
                _doing.Clear();
                if (Find(step.App) is { } shown) _doing[shown.Key] = "Uninstalling";
                Tell();
                _shell.Say($"{(step.ShowsWindow ? $"The uninstaller of {step.Name} is open. Follow its window" : $"Uninstalling {step.Name}")}, {index + 1} of {steps.Count}…");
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

        _shell.HistoryChanged();
        if (done > 0) await _shell.Rescan();
        await LookForLeftoversAsync(removed);
        _shell.Notify(problems.Count == 0 ? $"{PageParts.Count(done, "app")} uninstalled." : $"{done} of {steps.Count} uninstalled. {string.Join(' ', problems)}", problems.Count == 0 ? ToastSeverity.Success : ToastSeverity.Warning);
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
            RunContext.Log.Error("Apps", "An app could not be uninstalled", ex);
            return (UninstallOutcome.StillInstalled, $"{step.Name} could not be uninstalled: {ex.Message}");
        }
    }

    private async Task OpenWindowsAppsAsync(InstalledApplication app)
    {
        var spec = new ActionConfirmationSpec
        {
            Title = $"Uninstall {app.Name}?",
            Target = "Windows Settings → Installed apps",
            Safety = SafetyClassification.Routine,
            WhatChanges = $"{app.Name} has no uninstaller that LocalGuard can check and start. You can remove it in the list of Windows.",
            WhatStaysUntouched = "LocalGuard itself changes nothing.",
            ElevationNote = "Windows may ask for permission.",
            UndoNote = "Nothing to undo yet.",
            ConfirmVerb = "Open Settings"
        };
        if (await _shell.Confirm(spec) && !ShellLauncher.OpenInstalledApps(out var error)) _shell.Notify($"Windows Settings could not be opened: {error}", ToastSeverity.Error);
    }

    private static ActionConfirmationSpec MakerSpec(InstalledApplication app, ProgramCommand command) => new()
    {
        Title = $"Uninstall {app.Name}?",
        Target = $"{command.Program} {command.Arguments}".Trim(),
        Safety = SafetyClassification.Destructive,
        WhatChanges = "Its own uninstaller opens. Follow its window. LocalGuard then checks that the app is gone and looks for what it left behind.",
        WhatStaysUntouched = "Other apps. What happens to the settings of this app is up to its uninstaller, so read its questions.",
        ElevationNote = "Windows may ask for permission.",
        AdminPromptNote = AdminPrompt.ForUninstaller(command.Program),
        UndoNote = "Cannot be undone. Install the app again to get it back.",
        ConfirmVerb = "Uninstall",
        IsDestructive = true
    };

    private static ActionConfirmationSpec PackageSpec(InstalledApplication app) => new()
    {
        Title = $"Uninstall {app.Name}?",
        Target = $"{SourceIdToDisplayNameConverter.Format(app.Source)} · {(string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId)}",
        Safety = SafetyClassification.Destructive,
        WhatChanges = $"{SourceIdToDisplayNameConverter.Format(app.Source)} removes it.",
        WhatStaysUntouched = "Your files and all other apps.",
        ElevationNote = "Windows may ask for permission.",
        AdminPromptNote = AdminPrompt.ForHelper(onlyIfNeeded: true),
        UndoNote = "Cannot be undone. Install the app again to get it back.",
        ConfirmVerb = "Uninstall",
        IsDestructive = true
    };

    private static ActionConfirmationSpec ManySpec(UninstallPlan plan)
    {
        var names = plan.Steps.Select(s => s.ShowsWindow ? $"• {s.Name} (shows its own window)" : $"• {s.Name}");
        var notPossible = plan.NotPossible.Count == 0 ? string.Empty : $"\nNot possible here: {string.Join(", ", plan.NotPossible)}.";
        return new ActionConfirmationSpec
        {
            Title = plan.Steps.Count == 1 ? $"Uninstall {plan.Steps[0].Name}?" : $"Uninstall {plan.Steps.Count} apps?",
            Target = "One after the other, with their own uninstallers",
            Safety = SafetyClassification.Destructive,
            WhatChanges = $"{string.Join('\n', names)}\nThe others run without questions and use the standard answers of their makers. That can delete the settings of an app. To answer yourself, uninstall that app alone.{notPossible}",
            WhatStaysUntouched = "All other apps. An app that is open is asked to close. If it stays open, it is not uninstalled.",
            ElevationNote = "Windows may ask for permission for each app.",
            AdminPromptNote = "Windows names the maker each time, if the maker signed the uninstaller. If you choose No, only that app stays.",
            UndoNote = "Cannot be undone. Install an app again to get it back.",
            ConfirmVerb = "Uninstall",
            IsDestructive = true
        };
    }
}
