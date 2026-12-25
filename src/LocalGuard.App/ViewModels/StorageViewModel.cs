using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;

namespace LocalGuard.App.ViewModels;

/// <summary>What can be cleaned, and the cleaning. The Recycle Bin has its own question, because it can hold documents.</summary>
public sealed class StorageViewModel(SafeCacheCleaner cleaner, LocalGuardDb db, Shell shell, RecycleBinCleaner? bin = null)
{
    /// <summary>Less than this is as good as empty.</summary>
    private const double Nothing = 0.05;

    // Windows cleans these itself, after a permission. Their size is only known afterwards
    private static readonly (string Id, string Name, BrokerActionId Action)[] OfWindows =
    [
        ("windows.temp", SettingNames.CleanWindowsTemp, BrokerActionId.CleanupWindowsTempAndDeliveryOpt),
        ("windows.parts", SettingNames.CleanWindowsParts, BrokerActionId.DismStartComponentCleanup)
    ];

    private Dictionary<string, bool> _choices = db.GetCleaningChoices();

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }

    /// <summary>All places that were measured, the biggest first.</summary>
    public IReadOnlyList<CacheFootprintItem> Places { get; private set; } = [];
    public IReadOnlyList<CleanupHistoryRecord> History { get; private set; } = db.GetRecentCleanupHistory(50);
    public static IEnumerable<(string Id, string Name)> WindowsParts => OfWindows.Select(p => (p.Id, p.Name));

    /// <summary>Everything that may go, ticked or not.</summary>
    public IEnumerable<CacheFootprintItem> Cleanable => Places.Where(p => p.IsSafeCache && !IsEmpty(p));
    private IEnumerable<CacheFootprintItem> Chosen => Cleanable.Where(p => p.IsSelectedForCleanup);
    public double ChosenMb => Chosen.Sum(p => p.SizeMb ?? 0);
    public bool HasChoice => Chosen.Any() || OfWindows.Any(p => IsChosen(p.Id));

    public static bool IsEmpty(CacheFootprintItem place) => place.SizeMb <= Nothing;

    public bool IsChosen(string windowsPart) => _choices.GetValueOrDefault(windowsPart);

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        db.ApplyCleaningChoices(scan.Diagnostics.CacheFootprints);
        Places = [.. scan.Diagnostics.CacheFootprints.OrderByDescending(p => p.SizeMb ?? 0).ThenBy(p => p.Category, StringComparer.CurrentCultureIgnoreCase)];
        Tell();
    }

    /// <summary>Remembered for every later cleaning, also for the one after planned updates.</summary>
    public void Choose(string id, bool clean)
    {
        db.SetCleaningChoice(id, clean);
        _choices = db.GetCleaningChoices();
        db.ApplyCleaningChoices(Places);
        Tell();
    }

    public async Task CleanAsync()
    {
        var places = Chosen.ToList();
        var windows = OfWindows.Where(p => IsChosen(p.Id)).ToList();
        if (places.Count + windows.Count == 0)
        {
            shell.Notify("Tick something to clean first.", ToastSeverity.Info);
            return;
        }

        var size = ChosenMb > Nothing ? SizeText.OfMb(ChosenMb) : string.Empty;
        var isYes = await shell.Confirm(new Question
        {
            Title = size.Length > 0 ? $"Clean {size} of temporary files?" : "Clean now?", Lists = [new QuestionList(string.Empty, [.. places.Select(p => new TodoThing(p.Category, string.Empty)), .. windows.Select(w => new TodoThing(w.Name, string.Empty))])],
            WhatChanges = "Deletes these temporary files. An app that is open keeps its own.",
            Stays = "The Recycle Bin, apps, documents, sign-ins, saved passwords and browsing history.",
            Permission = windows.Count > 0 ? "Windows asks for permission once. Takes 2 to 6 minutes." : "No permission needed. Takes less than a minute.",
            WindowsAsks = windows.Count > 0 ? AdminPrompt.ForHelper() : null,
            Undo = "Cannot be undone, but apps make these files again when they need them.", Verb = ButtonNames.CleanSelected
        });
        if (!isYes) return;

        List<string> said = [];
        var hasFailed = false;
        if (places.Count > 0)
        {
            if (!shell.TryBegin()) return;
            try
            {
                shell.Say("Cleaning…");
                var result = await cleaner.CleanSelectedCachesAsync([.. places.Select(p => p.CategoryId)]);
                said.Add(result.Message);
                hasFailed = result.HasFailed;
            }
            catch (Exception ex)
            {
                RunContext.Log.Error("Storage", "The cleaning failed", ex);
                shell.Notify($"The cleaning stopped: {ex.Message}", ToastSeverity.Error);
                return;
            }
            finally
            {
                shell.End();
            }
        }

        if (windows.Count > 0)
        {
            var result = await shell.RunManyAsAdmin(new BrokerBatchRequest { Steps = [.. windows.Select(w => new BrokerBatchStep { StepId = w.Id, Action = w.Action, DisplayName = w.Name, Reason = "Chosen for cleaning" })] });
            hasFailed |= !result.Succeeded;
            said.Add(result.Succeeded ? "Windows cleaned its own files." : $"The files of Windows could not be cleaned. {result.FailureReason ?? $"{ScreenNames.Activity} says why."}");
        }

        await FinishAsync(string.Join(" ", said), !hasFailed);
    }

    public void OpenRecycleBin()
    {
        if (!ShellLauncher.OpenRecycleBin(out var error)) shell.Notify($"The Recycle Bin could not be opened. {error}", ToastSeverity.Error);
    }

    public async Task EmptyRecycleBinAsync()
    {
        if (bin is null) return;
        if (await Task.Run(bin.Read) is not { } contents)
        {
            shell.Notify("Windows did not say what is in the Recycle Bin, so nothing was deleted.", ToastSeverity.Error);
            return;
        }

        if (contents.Items == 0)
        {
            shell.Notify("The Recycle Bin is already empty.", ToastSeverity.Info);
            return;
        }

        var isYes = await shell.Confirm(new Question
        {
            Title = "Empty the Recycle Bin?", Target = $"{contents.CountText}, {SizeText.OfMb(contents.SizeMb)}", IsDestructive = true,
            WhatChanges = "Deletes everything in it for good, on all drives. It can hold your own documents and photos.",
            Stays = "Everything outside the Recycle Bin, and the Recycle Bins of other accounts.",
            Permission = "No permission needed. Usually takes less than a minute.", Undo = "Cannot be undone.", Verb = ButtonNames.EmptyRecycleBin
        });
        if (!isYes || !shell.TryBegin()) return;
        (bool IsComplete, string Summary) result;
        try
        {
            shell.Say("Emptying the Recycle Bin…");
            result = await Task.Run(() => bin.Empty(contents));
        }
        finally
        {
            shell.End();
        }

        await FinishAsync(result.Summary, result.IsComplete);
    }

    public Task DeletePreviousWindowsAsync() => shell.RunAsAdmin(BrokerActionId.RemovePreviousWindows, null, "Delete the previous Windows");

    private async Task FinishAsync(string message, bool isFine)
    {
        await shell.LookAgainAsync();
        History = db.GetRecentCleanupHistory(50);
        shell.HistoryChanged();
        Tell();
        shell.NotifyAbout(message, isFine ? ToastSeverity.Success : ToastSeverity.Warning, StoragePages.Done);
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
