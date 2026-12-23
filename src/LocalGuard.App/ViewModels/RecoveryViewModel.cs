using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed partial class RecoveryViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly ChronologicalPipelineEngine _pipeline;
    private readonly LocalNotificationService _notifications;
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly SetupInstaller _setup;
    private readonly Func<ActionConfirmationSpec, Task<bool>> _confirmSpec;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private ScanCoverage _coverage = new();
    [ObservableProperty] private string _systemRestoreSummaryText = "Unknown";
    [ObservableProperty] private string _scheduledScanSummaryText = "Not configured";
    [ObservableProperty] private string _selectedScheduleFrequency = "WEEKLY";
    [ObservableProperty] private string _selectedScheduleDay = "SUN";
    [ObservableProperty] private string _scheduleTimeText = "10:00";
    [ObservableProperty] private bool _scheduleScanOnline = true;
    [ObservableProperty] private bool _scheduleNotifyOnFindings = true;
    [ObservableProperty] private bool _scheduleAutoUpdateCleanup;
    [ObservableProperty] private string _scheduleOnlySummaryText = "All supported managers";
    [ObservableProperty] private string _activeSubView = "Restore";

    public ObservableCollection<SelectableEcosystemItem> ScheduleEcosystemFilters { get; } = [];

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    public string[] ScheduleFrequencyOptions { get; } = ["DAILY", "WEEKLY"];
    public string[] ScheduleDayOptions { get; } = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

    public ObservableCollection<RestorePointInfo> RestorePoints { get; } = [];
    public ObservableCollection<PackageRollbackRecord> RollbackHistory { get; } = [];
    public ObservableCollection<UpdateTrouble> CrashingApps { get; } = [];

    [GeneratedRegex(@"^([01]\d|2[0-3]):[0-5]\d\z", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ScheduleTimeRegex();

    public RecoveryViewModel(
        LocalGuardDb db,
        ChronologicalPipelineEngine pipeline,
        LocalNotificationService notifications,
        Func<BrokerActionId, string?, string, Task> runBroker,
        SetupInstaller setup,
        Func<ActionConfirmationSpec, Task<bool>> confirmSpec,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        PackageAdapterRegistry? registry = null)
    {
        _db = db;
        _pipeline = pipeline;
        _notifications = notifications;
        _runBroker = runBroker;
        _setup = setup;
        _confirmSpec = confirmSpec;
        _confirmAction = confirmAction;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;

        if (registry is not null)
        {
            foreach (var adapter in registry.GetSupportedAdapters().OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase))
            {
                ScheduleEcosystemFilters.Add(new SelectableEcosystemItem(adapter.Id, adapter.DisplayName, UpdateScheduleOnlySummary));
            }
        }
        UpdateScheduleOnlySummary();

        ReloadBaselines();
        ReloadRollbackHistory();
    }

    private void UpdateScheduleOnlySummary()
    {
        var count = ScheduleEcosystemFilters.Count(e => e.IsSelected);
        ScheduleOnlySummaryText = count == 0
            ? "All supported managers"
            : $"{count} manager(s) selected for auto-update";
    }

    [RelayCommand]
    private void ClearScheduleEcosystemFilter()
    {
        foreach (var item in ScheduleEcosystemFilters) item.IsSelected = false;
        UpdateScheduleOnlySummary();
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        Coverage = snapshot.Coverage;
        _snapshot = snapshot;
        ViewModelHelpers.ReplaceCollection(CrashingApps, snapshot.Updates.CrashingSinceUpdate);
        SystemRestoreSummaryText = snapshot.RecoveryInfo.SystemRestoreSummary;
        ScheduledScanSummaryText = snapshot.RecoveryInfo.ScheduledScanSummary;
        ViewModelHelpers.ReplaceCollection(RestorePoints, snapshot.RecoveryInfo.RestorePoints ?? []);
        ReloadBaselines();
        ReloadRollbackHistory();
    }

    public void ReloadRollbackHistory() =>
        ViewModelHelpers.ReplaceCollection(RollbackHistory, _db.GetRecentRollbackRecords(30));

    [RelayCommand]
    private async Task RollbackHistoryItemAsync(PackageRollbackRecord? record)
    {
        if (record is null) return;
        var confirmed = await _confirmAction(
            "Rollback Package Version",
            $"[{record.Source}] {record.PackageName} ({record.NewVersion} -> {record.PreviousVersion})",
            SafetyClassification.PotentiallyDisruptive,
            "Downgrades this package back to the previously recorded version.");
        if (!confirmed)
        {
            _setShellStatus($"Rollback cancelled for {record.PackageName}.");
            return;
        }

        if (!_tryAcquireBusy()) return;
        _setShellStatus($"Rolling back {record.PackageName} from {record.NewVersion} to {record.PreviousVersion}...");
        try
        {
            var (ok, summary) = await _pipeline.RollbackRecordAsync(record);
            ReloadRollbackHistory();
            _onHistoryChanged();
            if (ok)
            {
                await _refreshScan();
            }
            _setShellStatus(summary);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "A rollback failed", ex);
            _setShellStatus($"Rollback error for {record.PackageName}: {ex.Message}");
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task SendTestNotificationAsync()
    {
        try
        {
            var (_, summary) = await _notifications.SendNotificationAsync(
                "LocalGuard Local Alert Test",
                "Update and security alerts are ready. They are made on this PC.");
            _setShellStatus(summary);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "The test notification failed", ex);
            _setShellStatus($"Notification test failed: {ex.Message}");
        }
    }

    [RelayCommand] private Task RunCreateRestorePointAsync() => _runBroker(BrokerActionId.CreateRestorePoint, null, "Create System Restore point");

    [RelayCommand]
    private Task EnableScheduledScanAsync()
    {
        var spec = BuildScheduleSpec(unattendedUpdate: false);
        if (spec is null)
        {
            _setShellStatus("Enter a valid 24-hour schedule time (HH:mm) and valid day before scheduling.");
            return Task.CompletedTask;
        }
        return _runBroker(BrokerActionId.ScheduleScanTask, spec, $"Enable LocalGuard scheduled scan ({spec})");
    }

    [RelayCommand]
    private Task ScheduleAutoUpdateAsync()
    {
        var spec = BuildScheduleSpec(unattendedUpdate: true);
        if (spec is null)
        {
            _setShellStatus("Enter a valid 24-hour schedule time (HH:mm) and valid day before scheduling.");
            return Task.CompletedTask;
        }
        return _runBroker(BrokerActionId.ScheduleUnattendedUpdateTask, spec, $"Schedule unattended safe conservative auto-updates ({spec})");
    }

    internal string? BuildScheduleSpec()
    {
        var rawTime = (ScheduleTimeText ?? string.Empty).Trim();
        if (!ScheduleTimeRegex().IsMatch(rawTime)) return null;

        var freq = (SelectedScheduleFrequency ?? string.Empty).Trim();
        if (freq.Equals("DAILY", StringComparison.OrdinalIgnoreCase))
        {
            return $"DAILY@{rawTime}";
        }

        var day = (SelectedScheduleDay ?? string.Empty).Trim().ToUpperInvariant();
        if (!ScheduleDayOptions.Contains(day, StringComparer.Ordinal)) return null;
        return $"WEEKLY:{day}@{rawTime}";
    }

    internal string? BuildScheduleSpec(bool unattendedUpdate)
    {
        var baseSpec = BuildScheduleSpec();
        if (baseSpec is null) return null;

        var options = new List<string>();
        if (unattendedUpdate)
        {
            options.Add(ScheduleNotifyOnFindings ? "NOTIFY" : "SILENT");
            options.Add(ScheduleAutoUpdateCleanup ? "CLEANUP" : "NOCLEANUP");
            var selectedSources = ScheduleEcosystemFilters
                .Where(e => e.IsSelected)
                .Select(e => e.Id)
                .Take(12)
                .ToList();
            if (selectedSources.Count > 0)
            {
                options.Add($"ONLY:{string.Join("+", selectedSources)}");
            }
        }
        else
        {
            options.Add(ScheduleScanOnline ? "ONLINE" : "OFFLINE");
            options.Add(ScheduleNotifyOnFindings ? "NOTIFY" : "SILENT");
        }

        return $"{baseSpec}|{string.Join(",", options)}";
    }

    [RelayCommand] private Task DisableScheduledScanAsync() => _runBroker(BrokerActionId.RemoveScheduledScanTask, null, "Remove LocalGuard scheduled scan");
    [RelayCommand] private Task DisableAutoUpdateTaskAsync() => _runBroker(BrokerActionId.RemoveAutoUpdateTask, null, "Remove LocalGuard unattended auto-update task");
}
