using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Makers;

namespace LocalGuard.App.ViewModels;

/// <summary>Updates that so far only the makers offer. Each one is started by hand, because the maker's own installer opens.</summary>
public sealed partial class UpdatesViewModel
{
    private readonly MakerUpdateService? _makers;

    [ObservableProperty] private bool _hasMakerUpdates;

    public ObservableCollection<MakerUpdate> MakerUpdates { get; } = [];

    private void ShowMakerUpdates(UpdateSummary updates)
    {
        ViewModelHelpers.ReplaceCollection(MakerUpdates, updates.FromMakers.OrderBy(u => u.Name, StringComparer.CurrentCultureIgnoreCase));
        HasMakerUpdates = MakerUpdates.Count > 0;
    }

    [RelayCommand]
    private void OpenMakerPage(MakerUpdate? update)
    {
        if (update is not null && !ShellLauncher.OpenHttpsUrl(update.Page, out var error)) _setShellStatus($"The page could not be opened: {error}");
    }

    [RelayCommand]
    private async Task UpdateFromMakerAsync(MakerUpdate? update)
    {
        if (update is null || _makers is null || _onConfirmSpec is null) return;
        var check = await _makers.CheckAsync(update);
        if (check.Signer is null)
        {
            _onNotify?.Invoke($"{check.Problem} Get the update from its maker's page.", ToastSeverity.Warning);
            return;
        }

        if (!await _onConfirmSpec(Describe(update, check.Signer)) || !_tryAcquireBusy()) return;
        try
        {
            var lastShown = -1;
            var (succeeded, message) = await _makers.InstallAsync(update, check.Signer, part =>
            {
                var percent = (int)(part * 100);
                if (percent == lastShown) return;
                lastShown = percent;
                Avalonia.Threading.Dispatcher.UIThread.Post(() => _setShellStatus(percent < 100 ? $"Downloading {update.Name}: {percent}%" : $"The installer of {update.Name} opens. LocalGuard waits until it is finished."));
            });
            _onNotify?.Invoke(message, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            if (succeeded) await _refreshScan();
        }
        finally
        {
            _releaseBusy();
        }
    }

    private static ActionConfirmationSpec Describe(MakerUpdate update, string signer) => new()
    {
        Title = $"Update {update.Name}",
        Target = $"{update.InstalledVersion} → {update.NewVersion}, from {update.Server}",
        Safety = SafetyClassification.PotentiallyDisruptive,
        WhatChanges = $"Downloads the maker's installer. It opens only if it is signed by {signer}, like your copy, and has exactly the content in the security list (SHA-256 {update.Sha256}). Follow its window. LocalGuard then checks the installed version.",
        WhatStaysUntouched = "Other apps. What happens to this app's settings is up to its installer.",
        ElevationNote = "The installer may ask for Windows Admin permission.",
        AdminPromptNote = $"If Windows asks, it names {signer}. Choose No if it names someone else.",
        UndoNote = $"LocalGuard cannot undo this. The version is in the list since {update.FirstSeen.ToString("MMM d, yyyy", CultureInfo.CurrentCulture)}. If it is only a few days old, waiting is safer unless it closes a hole.",
        ConfirmVerb = "Download and Open"
    };
}
