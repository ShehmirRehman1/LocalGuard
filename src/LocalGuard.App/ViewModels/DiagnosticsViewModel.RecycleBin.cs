using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Windows;

namespace LocalGuard.App.ViewModels;

/// <summary>
/// The Recycle Bin has its own button and its own question. The other cleaning promises that documents stay untouched and
/// that everything can be downloaded again, and neither is true here.
/// </summary>
public sealed partial class DiagnosticsViewModel
{
    private readonly RecycleBinCleaner? _recycleBin;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRecycleBinContents), nameof(RecycleBinText))]
    private RecycleBinContents? _recycleBinContents;

    public bool HasRecycleBinContents => RecycleBinContents is { Items: > 0 };

    public string RecycleBinText => RecycleBinContents is { } contents ? Describe(contents) : string.Empty;

    private static string Describe(RecycleBinContents contents) => $"{contents.CountText}, {MbToHumanSizeConverter.FormatMb(contents.SizeMb)}";

    [RelayCommand]
    private void OpenRecycleBin()
    {
        if (!ShellLauncher.OpenRecycleBin(out var error)) Notify($"The Recycle Bin could not be opened. {error}", ToastSeverity.Error);
    }

    [RelayCommand]
    private async Task EmptyRecycleBinAsync()
    {
        if (_recycleBin is null) return;
        if (await Task.Run(_recycleBin.Read) is not { } contents)
        {
            Notify("Windows did not say what is in the Recycle Bin, so nothing was deleted.", ToastSeverity.Error);
            return;
        }

        if (contents.Items == 0)
        {
            Notify("The Recycle Bin is already empty.", ToastSeverity.Info);
            return;
        }

        var spec = new ActionConfirmationSpec
        {
            Title = "Empty the Recycle Bin",
            Target = $"Recycle Bin on all drives: {Describe(contents)}",
            Safety = SafetyClassification.Destructive,
            WhatChanges = "Permanently deletes everything in your Recycle Bin. These can be your own documents and photos, so look inside first if you are not sure.",
            WhatStaysUntouched = "Everything outside the Recycle Bin, and the Recycle Bins of other accounts on this PC.",
            ElevationNote = "Runs as standard user (no Admin prompt) · Usually under a minute",
            UndoNote = "Cannot be undone. Windows no longer offers to restore these files.",
            ConfirmVerb = "Delete Forever",
            IsDestructive = true
        };
        var isConfirmed = _onConfirmSpec is not null ? await _onConfirmSpec(spec) : await _confirmAction(spec.Title, spec.Target, spec.Safety, spec.WhatChanges);
        if (!isConfirmed)
        {
            Notify("The Recycle Bin was left as it is.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        (bool IsComplete, string Summary) result;
        try
        {
            _setShellStatus("Emptying the Recycle Bin…");
            result = await Task.Run(() => _recycleBin.Empty(contents));
        }
        finally
        {
            _releaseBusy();
        }

        await _refreshScan();
        ReloadCleanupHistory();
        _onHistoryChanged();
        Notify(result.Summary, result.IsComplete ? ToastSeverity.Success : ToastSeverity.Warning);
    }
}
