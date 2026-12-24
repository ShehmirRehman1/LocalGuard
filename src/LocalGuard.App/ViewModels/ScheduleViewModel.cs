using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>Scans and updates that Windows starts at a fixed time. Changes wait for Save, so that Windows asks for permission only once.</summary>
public sealed class ScheduleViewModel(LocalGuardDb db, LocalNotificationService notifications, Shell shell)
{
    private static readonly PlannedRun UsualScan = new(false, DayOfWeek.Sunday, "10:00");
    private static readonly PlannedRun UsualUpdate = new(true, DayOfWeek.Sunday, "12:00");

    private RecoveryInfo? _known;
    private PlannedRun? _savedScan;
    private PlannedRun? _savedUpdate;
    private PlannedRun _scan = UsualScan;
    private PlannedRun _update = UsualUpdate;
    private bool _wantsScan;
    private bool _wantsUpdate;

    public event EventHandler? Changed;

    /// <summary>False when Windows did not say whether something is planned.</summary>
    public bool IsKnown => _known?.PlannedRuns is not null;

    /// <summary>What is planned now, or null.</summary>
    public PlannedRun? SavedUpdate => _savedUpdate;
    public PlannedRun? SavedScan => _savedScan;

    /// <summary>What Save would plan, or null.</summary>
    public PlannedRun? Scan => _wantsScan ? _scan : null;
    public PlannedRun? Update => _wantsUpdate ? _update : null;
    public bool HasChanges => Scan != _savedScan || Update != _savedUpdate;

    public bool LooksOnline { get => db.GetPlannedScansLookOnline(); set => db.SetPlannedScansLookOnline(value); }

    public bool Tells { get => db.GetTellAfterPlannedRuns(); set => db.SetTellAfterPlannedRuns(value); }

    public bool UsesLimitedInternet { get => db.GetAllowScheduledUpdatesOnMetered(); set => db.SetAllowScheduledUpdatesOnMetered(value); }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        var hadChanges = HasChanges;
        _known = snapshot.RecoveryInfo;
        _savedScan = _known.PlannedRuns?.Find(r => !r.Installs);
        _savedUpdate = _known.PlannedRuns?.Find(r => r.Installs);
        if (!hadChanges) TakeSaved(); // a scan in the background must not undo what somebody is choosing
        Tell();
    }

    public void Want(bool installs, bool wanted)
    {
        if (installs) _wantsUpdate = wanted;
        else _wantsScan = wanted;
        Tell();
    }

    public void Plan(PlannedRun run)
    {
        if (run.Installs) _update = run;
        else _scan = run;
        Tell();
    }

    public async Task SaveAsync()
    {
        var (scan, update) = (Scan, Update);
        var scanStep = scan == _savedScan ? null : StepFor(scan, BrokerActionId.ScheduleScanTask, BrokerActionId.RemoveScheduledScanTask);
        var updateStep = update == _savedUpdate ? null : StepFor(update, BrokerActionId.ScheduleUnattendedUpdateTask, BrokerActionId.RemoveAutoUpdateTask);
        List<BrokerBatchStep> steps = [.. new[] { scanStep, updateStep }.OfType<BrokerBatchStep>()];
        if (steps.Count == 0 || !await shell.Confirm(Ask())) return;

        var result = await shell.RunManyAsAdmin(new BrokerBatchRequest { Steps = steps });
        // Each step counts by itself, because Windows can take one and refuse the other
        bool IsDone(BrokerBatchStep? step) => step is not null && (result.Succeeded || result.StepResults.Exists(r => r.StepId == step.StepId && r.Succeeded));
        if (IsDone(scanStep)) _savedScan = scan;
        if (IsDone(updateStep)) _savedUpdate = update;
        if (_known is not null && (IsDone(scanStep) || IsDone(updateStep))) _known.PlannedRuns = [.. new[] { _savedScan, _savedUpdate }.OfType<PlannedRun>()];
        Tell();
        var why = result.FailureReason ?? result.StepResults.Find(s => !s.Succeeded)?.Summary;
        if (result.Succeeded) shell.Notify("The plan is saved.", ToastSeverity.Success);
        else shell.Notify($"{(steps.Exists(IsDone) ? "Only a part of the plan was saved." : "The plan was not saved.")} {why}".Trim(), ToastSeverity.Error);
    }

    public async Task SendTestMessageAsync()
    {
        try
        {
            var (succeeded, summary) = await notifications.SendNotificationAsync("LocalGuard", "This is a test. Messages work.");
            if (!succeeded) shell.Notify(summary, ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Schedule", "The test message failed", ex);
            shell.Notify($"The test message failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    private Question Ask()
    {
        var does = new[]
        {
            Scan == _savedScan ? null : Scan is null ? "LocalGuard no longer scans by itself." : $"LocalGuard scans {Scan.When}. A scan installs nothing.",
            Update == _savedUpdate ? null : Update is null ? "LocalGuard no longer updates by itself." : $"LocalGuard installs updates {Update.When}, by your rules. When one needs permission, Windows asks at that moment. Without an answer that app keeps its old version. On battery the updates wait for the next time."
        };
        return new Question
        {
            Title = "Save this plan?",
            Target = "The task list of Windows",
            WhatChanges = string.Join(" ", does.OfType<string>()),
            Stays = "Nothing else on this PC changes now.",
            Permission = "Windows asks for permission once.",
            WindowsAsks = AdminPrompt.ForHelper(),
            Undo = "Turn it off or change it here at any time.",
            Verb = "Save"
        };
    }

    private static BrokerBatchStep StepFor(PlannedRun? run, BrokerActionId plan, BrokerActionId remove) => new()
    {
        Action = run is null ? remove : plan, TargetId = run?.ToSpec(), DisplayName = run?.Describe() ?? "Remove a planned run", Reason = "Chosen under Automatic updates"
    };

    private void TakeSaved()
    {
        (_wantsScan, _wantsUpdate) = (_savedScan is not null, _savedUpdate is not null);
        (_scan, _update) = (_savedScan ?? _scan, _savedUpdate ?? _update);
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
