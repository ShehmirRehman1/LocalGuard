using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>The folders in which Windows looks for commands. Only the person's own list is ever changed.</summary>
public sealed class PathViewModel(PathRepairService repair, Shell shell)
{
    public event EventHandler? Changed;

    /// <summary>What cleaning would remove.</summary>
    public PathCleanupPreview Preview { get; private set; } = repair.PreviewUserPathCleanup();
    public bool CanClean => Preview is { Supported: true } p && p.DuplicatesRemoved + p.MissingRemoved > 0;
    public bool HasCopy { get; private set; } = repair.HasBackup();

    public void Read()
    {
        (Preview, HasCopy) = (repair.PreviewUserPathCleanup(), repair.HasBackup());
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public Task CleanAsync() => ChangeAsync("Clean PATH?", "Removes doubled and missing folders from your own PATH.", $"A copy is saved first. {ButtonNames.RestorePath} brings it back.", ButtonNames.CleanPath, repair.ApplyUserPathCleanup);

    public Task PutBackAsync() => ChangeAsync("Put the old PATH back?", "Your PATH becomes what it was before the last cleaning.", $"{ButtonNames.CleanPath} removes the same folders again.", ButtonNames.RestorePath, repair.RestorePreviousUserPath);

    private async Task ChangeAsync(string title, string what, string undo, string verb, Func<(bool Succeeded, string Summary)> change)
    {
        var isYes = await shell.Confirm(new ActionConfirmationSpec
        {
            Title = title, Target = "The PATH of your account", Safety = SafetyClassification.PotentiallyDisruptive, WhatChanges = what,
            WhatStaysUntouched = "The PATH of the whole PC. All other folders keep their order.", ElevationNote = "No permission needed. Takes a second.", UndoNote = undo, ConfirmVerb = verb
        });
        if (!isYes || !shell.TryBegin()) return;
        try
        {
            var (isDone, summary) = change();
            Read();
            shell.HistoryChanged();
            if (isDone) await shell.Rescan();
            shell.Notify(summary, isDone ? ToastSeverity.Success : ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Path", "The PATH could not be changed", ex);
            shell.Notify($"The PATH could not be changed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            shell.End();
        }
    }
}
