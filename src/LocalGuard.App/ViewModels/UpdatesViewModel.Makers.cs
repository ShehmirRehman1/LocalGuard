using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>Updates that so far only the makers offer. Each one is started by hand, because the maker's own installer opens.</summary>
public sealed partial class UpdatesViewModel
{
    public async Task UpdateFromMakerAsync(MakerUpdate update)
    {
        if (_helpers.Makers is not { } makers) return;
        var check = await makers.CheckAsync(update);
        if (check.Signer is null)
        {
            _shell.Notify($"{check.Problem} Get the update from its maker's page.", ToastSeverity.Warning);
            return;
        }

        if (!await _shell.Confirm(Describe(update, check.Signer)) || !_shell.TryBegin()) return;
        try
        {
            var lastShown = -1;
            var (succeeded, message) = await makers.InstallAsync(update, check.Signer, part =>
            {
                var percent = (int)(part * 100);
                if (percent == lastShown) return;
                lastShown = percent;
                Avalonia.Threading.Dispatcher.UIThread.Post(() => _shell.Say(percent < 100 ? $"Downloading {update.Name}, {percent}%…" : $"The installer of {update.Name} is open. Follow its window…"));
            });
            _shell.Notify(message, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
            if (succeeded) await _shell.Rescan();
        }
        finally
        {
            _shell.End();
        }
    }

    private static ActionConfirmationSpec Describe(MakerUpdate update, string signer) => new()
    {
        Title = $"Update {update.Name}?",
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
