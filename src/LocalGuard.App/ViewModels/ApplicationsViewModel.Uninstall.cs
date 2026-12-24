using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Uninstall;

namespace LocalGuard.App.ViewModels;

/// <summary>Uninstalling: through a package manager, or with the uninstaller that came with the app. Then a look at what stayed.</summary>
public sealed partial class ApplicationsViewModel
{
    private const string WindowsList = "WindowsRegistry";
    private readonly UninstallService? _uninstaller;

    public LeftoversViewModel? Leftovers { get; }

    [RelayCommand]
    private async Task UninstallApplicationAsync(InstalledApplication? app)
    {
        if (app is null) return;
        var entry = _uninstaller is null ? null : await Task.Run(() => _uninstaller.FindEntryAsync(app));
        var isMaker = _uninstaller is not null && app.Source.Equals(WindowsList, StringComparison.OrdinalIgnoreCase);
        var command = UninstallService.OwnUninstaller(app, entry);
        if (isMaker && command is null)
        {
            await OpenWindowsAppsAsync(app);
            return;
        }

        var spec = command is null ? PackageSpec(app) : MakerSpec(app, command);
        if (!await ConfirmAsync(spec))
        {
            Notify($"Canceled uninstall for {app.Name}.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            if (command is not null) _setShellStatus($"The uninstaller of {app.Name} is open. LocalGuard waits until it is finished.");
            var (succeeded, summary) = command is not null ? await RunMakerAsync(entry!, command) : await RunPackageAsync(app, entry);
            Notify(summary, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            if (!succeeded) return;
            await _refreshScan();
            if (entry is not null) await ShowLeftoversAsync([entry]);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Applications", "An app could not be uninstalled", ex);
            Notify($"Uninstall failed for {app.Name}: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _releaseBusy();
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
        var result = await _executor.UninstallPackageAsync(app.Source, IdOf(app), ct => _uninstaller?.FindUninstallProblemAsync(app, entry, ct) ?? Task.FromResult<string?>(null));
        return (result.Succeeded, result.Summary);
    }

    private async Task ShowLeftoversAsync(List<RemovableApp> removed)
    {
        if (Leftovers is null || removed.Count == 0 || await Leftovers.LookForAsync(removed, _snapshot?.SoftwareInventory.Applications ?? []) is 0) return;
        ActiveSubView = "Leftovers";
    }

    private async Task OpenWindowsAppsAsync(InstalledApplication app)
    {
        var spec = new ActionConfirmationSpec
        {
            Title = $"Uninstall {app.Name}",
            Target = "Windows Settings → Installed apps",
            Safety = SafetyClassification.Routine,
            WhatChanges = $"{app.Name} did not leave a normal uninstaller that LocalGuard can check and start. LocalGuard opens the Windows list of apps, where you can remove it.",
            WhatStaysUntouched = "LocalGuard itself changes nothing.",
            ElevationNote = "Runs with your normal permissions.",
            UndoNote = "Nothing to undo yet.",
            ConfirmVerb = "Open Settings"
        };
        if (await ConfirmAsync(spec) && !ShellLauncher.OpenInstalledApps(out var error)) Notify($"Could not open Windows Settings: {error}", ToastSeverity.Error);
    }

    private Task<bool> ConfirmAsync(ActionConfirmationSpec spec) => _onConfirmSpec is not null ? _onConfirmSpec(spec) : _confirmAction(spec.Title, spec.Target, spec.Safety, spec.WhatChanges);

    private static string IdOf(InstalledApplication app) => string.IsNullOrWhiteSpace(app.PackageId) ? app.Name : app.PackageId;

    private static ActionConfirmationSpec MakerSpec(InstalledApplication app, ProgramCommand command) => new()
    {
        Title = $"Uninstall {app.Name}",
        Target = $"{command.Program} {command.Arguments}".Trim(),
        Safety = SafetyClassification.Destructive,
        WhatChanges = $"Opens the uninstaller that came with {app.Name}. Follow its window. LocalGuard then checks that the app is gone and looks for what it left behind.",
        WhatStaysUntouched = "LocalGuard removes nothing itself. What the uninstaller removes, such as settings, is up to the app's maker, so read its questions.",
        ElevationNote = "The uninstaller may ask for Windows Admin permission.",
        AdminPromptNote = AdminPrompt.ForUninstaller(command.Program),
        UndoNote = "Cannot be undone here. Install the app again to get it back.",
        ConfirmVerb = "Open Uninstaller",
        IsDestructive = true
    };

    private static ActionConfirmationSpec PackageSpec(InstalledApplication app) => new()
    {
        Title = $"Uninstall {app.Name}",
        Target = $"{SourceIdToDisplayNameConverter.Format(app.Source)} · {IdOf(app)}",
        Safety = SafetyClassification.Destructive,
        WhatChanges = $"Removes {app.Name} using its owning package manager.",
        WhatStaysUntouched = "Your personal files and other installed apps stay untouched.",
        ElevationNote = "May ask for Windows Admin permission depending on the app.",
        AdminPromptNote = AdminPrompt.ForHelper(onlyIfNeeded: true),
        UndoNote = "Can be reinstalled later through its package manager.",
        ConfirmVerb = "Uninstall",
        IsDestructive = true
    };
}
