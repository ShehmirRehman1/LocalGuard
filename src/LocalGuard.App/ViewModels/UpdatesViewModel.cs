using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Execution;

namespace LocalGuard.App.ViewModels;

public sealed class LiveUpdateTimelineItem
{
    public string TimestampText { get; init; } = string.Empty;
    public string PackageName { get; init; } = string.Empty;
    public string Source { get; init; } = string.Empty;
    public string State { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
}

public sealed partial class SelectablePlanItemViewModel : ObservableObject
{
    private readonly Action<SelectablePlanItemViewModel> _onChanged;

    public MaintenancePlanItem PlanItem { get; }
    public PendingUpdateItem Update => PlanItem.Update;
    public string Key => $"{Update.Source}:{Update.Id}";
    public PlanItemDisposition Disposition => PlanItem.Disposition;
    public bool IsOptional => Disposition == PlanItemDisposition.OptionalDriver;
    public bool CanSelect => (Disposition == PlanItemDisposition.WillUpdate || IsOptional) && !Update.IsBlockedByRunningProcess;

    /// <summary>Shown on the row itself, so a held update never looks like it was forgotten.</summary>
    public bool ShowsHoldLabel => Disposition is PlanItemDisposition.WaitingForAge or PlanItemDisposition.KeepsFailing
        or PlanItemDisposition.UnknownVersion or PlanItemDisposition.OptionalDriver or PlanItemDisposition.NeedsFreshInstall;

    [ObservableProperty] private bool _isSelected;

    public SelectablePlanItemViewModel(MaintenancePlanItem planItem, Action<SelectablePlanItemViewModel> onChanged)
    {
        PlanItem = planItem;
        _onChanged = onChanged;
        _isSelected = CanSelect && !IsOptional;
    }

    partial void OnIsSelectedChanged(bool value) => _onChanged(this);
}

public sealed partial class UpdatesViewModel : ObservableObject, IDisposable
{
    private readonly MaintenanceExecutionService _executor;
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string, Task<bool>> _runBroker;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<IReadOnlyList<string>> _getExclusions;
    private readonly Action<string> _addExclusion;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action<UpdateChoices> _onChoicesChanged;
    private readonly Action? _onOnlineCheckRequested;
    private readonly Action? _onPinnedChanged;
    private readonly Action<string, ToastSeverity>? _onNotify;
    private readonly Func<ActionConfirmationSpec, Task<bool>>? _onConfirmSpec;
    private readonly Action<string, string?>? _onNavigate;

    // Remembered separately from the visible rows so that searching never re-checks an update the user unchecked
    private readonly HashSet<string> _uncheckedKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _tickedOptionalKeys = new(StringComparer.OrdinalIgnoreCase);
    private DeviceScanSnapshot? _snapshot;
    private CancellationTokenSource? _batchCts;

    [ObservableProperty] private UpdateScope _selectedScope;
    [ObservableProperty] private bool _hasOnlineUpdateCheck;
    [ObservableProperty] private string _planSummaryText = "Check online to see available app and Windows updates.";
    [ObservableProperty] private string _lastBatchSummaryText = "No updates installed in this session yet.";
    [ObservableProperty] private string _updateSearchQuery = string.Empty;
    [ObservableProperty] private bool _hasUpdateSearchQuery;
    [ObservableProperty] private string _activeSubView = "Pending";
    [ObservableProperty] private MaintenancePlanItem? _selectedPlanItem;
    [ObservableProperty] private SelectablePlanItemViewModel? _selectedPlanRow;
    [ObservableProperty] private string _pendingTabLabel = TabNames.Available;
    [ObservableProperty] private string _rulesTabLabel = TabNames.Rules;
    [ObservableProperty] private string _approvedActionLabel = ButtonNames.UpdateSelected;
    [ObservableProperty] private bool _canApplyUpdates;
    [ObservableProperty] private bool _isBatchExecuting;
    [ObservableProperty] private bool _showExecutionTimeline;
    [ObservableProperty] private string _liveProgressHeadline = string.Empty;
    [ObservableProperty] private double _liveProgressPercent;
    [ObservableProperty] private bool _showOfflineBanner;
    [ObservableProperty] private bool _showUpToDateBanner;
    [ObservableProperty] private bool _showCheckFailedBanner;
    [ObservableProperty] private string _checkFailedText = string.Empty;
    [ObservableProperty] private bool _hasPlanItems;

    public UpdateScope[] ScopeOptions { get; } = Enum.GetValues<UpdateScope>();
    public ObservableCollection<PendingUpdateItem> PendingUpdates { get; } = [];
    public ObservableCollection<MaintenancePlanItem> PlanItems { get; } = [];
    public ObservableCollection<MaintenancePlanItem> FilteredPlanItems { get; } = [];
    public ObservableCollection<SelectablePlanItemViewModel> FilteredPlanRows { get; } = [];
    public ObservableCollection<BatchExecutionItem> BatchExecutionItems { get; } = [];
    public ObservableCollection<LiveUpdateTimelineItem> LiveTimelineItems { get; } = [];
    public ObservableCollection<SkippedVersionRecord> SkippedVersions { get; } = [];
    public ObservableCollection<PinnedPackageRecord> PinnedPackages { get; } = [];
    public ObservableCollection<string> ExcludedIds { get; } = [];

    public UpdatesViewModel(
        MaintenanceExecutionService executor,
        LocalGuardDb db,
        Func<BrokerActionId, string?, string, Task<bool>> runBroker,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<IReadOnlyList<string>> getExclusions,
        Action<string> addExclusion,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action<UpdateChoices> onChoicesChanged,
        Action? onOnlineCheckRequested = null,
        Action? onPinnedChanged = null,
        Action<string, ToastSeverity>? onNotify = null,
        Func<ActionConfirmationSpec, Task<bool>>? onConfirmSpec = null,
        Action<string, string?>? onNavigate = null,
        MakerUpdateService? makers = null)
    {
        _executor = executor;
        _db = db;
        _runBroker = runBroker;
        _confirmAction = confirmAction;
        _getExclusions = getExclusions;
        _addExclusion = addExclusion;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _onChoicesChanged = onChoicesChanged;
        _onOnlineCheckRequested = onOnlineCheckRequested;
        _onPinnedChanged = onPinnedChanged;
        _onNotify = onNotify;
        _onConfirmSpec = onConfirmSpec;
        _onNavigate = onNavigate;
        _makers = makers;

        _selectedScope = _db.GetUpdateChoices().Scope;
        _closeOpenApps = _db.GetCloseOpenAppsForUpdates();
        _openToTest = _db.GetOpenToTestAfterUpdates();
        _goBackWhenBroken = _db.GetGoBackWhenBroken();
        ReloadRules();
        RefreshBannerStates();
    }

    partial void OnSelectedScopeChanged(UpdateScope value)
    {
        var choices = _db.GetUpdateChoices() with { Scope = value };
        _db.SetUpdateChoices(choices);
        RebuildPlan();
        _onChoicesChanged(choices);
    }

    partial void OnUpdateSearchQueryChanged(string value)
    {
        HasUpdateSearchQuery = !string.IsNullOrWhiteSpace(value);
        RefreshFilteredPlan();
    }

    partial void OnSelectedPlanRowChanged(SelectablePlanItemViewModel? value)
    {
        SelectedPlanItem = value?.PlanItem;
    }

    [RelayCommand]
    private void ClearUpdateSearch() => UpdateSearchQuery = string.Empty;

    [RelayCommand]
    private void RequestOnlineCheck()
    {
        if (_onOnlineCheckRequested is not null)
        {
            _onOnlineCheckRequested();
        }
        else
        {
            _ = _refreshScan();
        }
    }

    [RelayCommand]
    private void SelectAllApproved()
    {
        foreach (var row in FilteredPlanRows)
        {
            if (row.CanSelect && !row.IsOptional) row.IsSelected = true;
        }
        RecalculateSelectedCounts();
    }

    [RelayCommand]
    private void SelectNoneApproved()
    {
        foreach (var row in FilteredPlanRows)
        {
            if (row.CanSelect) row.IsSelected = false;
        }
        RecalculateSelectedCounts();
    }

    [RelayCommand]
    private void OpenExclusionsInSettings() => _onNavigate?.Invoke("Settings", null);

    private void RefreshFilteredPlan()
    {
        var q = (UpdateSearchQuery ?? string.Empty).Trim();
        var filtered = PlanItems.Where(i =>
            string.IsNullOrEmpty(q) ||
            i.Update.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            i.Update.Id.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            i.Update.Source.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            i.Reason.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        var selectedKey = SelectedPlanItem is null ? null : $"{SelectedPlanItem.Update.Source}:{SelectedPlanItem.Update.Id}";
        ViewModelHelpers.ReplaceCollection(FilteredPlanItems, filtered);
        var rows = filtered.Select(item =>
        {
            var vm = new SelectablePlanItemViewModel(item, OnRowSelectionChanged);
            if (vm.IsOptional) vm.IsSelected = _tickedOptionalKeys.Contains(vm.Key);
            else if (vm.CanSelect && _uncheckedKeys.Contains(vm.Key)) vm.IsSelected = false;
            return vm;
        }).ToList();

        ViewModelHelpers.ReplaceCollection(FilteredPlanRows, rows);
        SelectedPlanRow = selectedKey is not null
            ? FilteredPlanRows.FirstOrDefault(r => $"{r.Update.Source}:{r.Update.Id}".Equals(selectedKey, StringComparison.OrdinalIgnoreCase)) ?? FilteredPlanRows.FirstOrDefault()
            : FilteredPlanRows.FirstOrDefault();
        SelectedPlanItem = SelectedPlanRow?.PlanItem;
        HasPlanItems = FilteredPlanRows.Count > 0;
        RecalculateSelectedCounts();
        RefreshBannerStates();
    }

    private void OnRowSelectionChanged(SelectablePlanItemViewModel row)
    {
        if (row.IsOptional)
        {
            if (row.IsSelected) _tickedOptionalKeys.Add(row.Key);
            else _tickedOptionalKeys.Remove(row.Key);
        }
        else if (row.IsSelected) _uncheckedKeys.Remove(row.Key);
        else _uncheckedKeys.Add(row.Key);
        RecalculateSelectedCounts();
    }

    private void RecalculateSelectedCounts()
    {
        var count = FilteredPlanRows.Count(r => r.CanSelect && r.IsSelected);
        CanApplyUpdates = count > 0 && !IsBatchExecuting;
        ApprovedActionLabel = count > 0 ? $"{ButtonNames.UpdateSelected} ({count})" : ButtonNames.UpdateSelected;
    }

    private void RefreshBannerStates()
    {
        ShowOfflineBanner = !HasOnlineUpdateCheck && PlanItems.Count == 0;
        var failed = HasOnlineUpdateCheck ? _snapshot?.Updates.FailedChecks ?? [] : [];
        ShowCheckFailedBanner = failed.Count > 0;
        CheckFailedText = failed.Count > 0
            ? $"No answer from: {string.Join(", ", failed)}. Updates for these may exist but are not listed."
            : string.Empty;
        ShowUpToDateBanner = HasOnlineUpdateCheck && PlanItems.Count == 0 && failed.Count == 0;
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        _snapshot = snapshot;
        HasOnlineUpdateCheck = snapshot.Updates.OnlineChecksPerformed;
        ViewModelHelpers.ReplaceCollection(PendingUpdates, snapshot.Updates.PendingUpdates);
        ShowMakerUpdates(snapshot.Updates);
        ShowUncovered(snapshot.Updates);
        ReloadRules();
        RebuildPlan();
    }

    public void ReloadRules()
    {
        ViewModelHelpers.ReplaceCollection(SkippedVersions, _db.GetSkippedVersions());
        ViewModelHelpers.ReplaceCollection(PinnedPackages, _db.GetPinnedPackages());
        ViewModelHelpers.ReplaceCollection(ExcludedIds, _getExclusions());
        var totalRules = SkippedVersions.Count + PinnedPackages.Count + ExcludedIds.Count;
        RulesTabLabel = totalRules > 0 ? $"{TabNames.Rules} ({totalRules})" : TabNames.Rules;
    }

    [RelayCommand]
    private void SelectSubView(string? view)
    {
        if (!string.IsNullOrWhiteSpace(view))
        {
            ActiveSubView = view;
        }
    }

    public void RebuildPlan()
    {
        ReloadRules();
        if (_snapshot is null)
        {
            PlanItems.Clear();
            FilteredPlanItems.Clear();
            FilteredPlanRows.Clear();
            SelectedPlanItem = null;
            SelectedPlanRow = null;
            HasPlanItems = false;
            PendingTabLabel = TabNames.Available;
            CanApplyUpdates = false;
            ApprovedActionLabel = ButtonNames.UpdateSelected;
            RefreshBannerStates();
            return;
        }

        var plan = BuildPlan(_snapshot);
        ViewModelHelpers.ReplaceCollection(PlanItems, plan.Items);
        RefreshFilteredPlan();
        PendingTabLabel = plan.Items.Count > 0 ? $"{TabNames.Available} ({plan.Items.Count})" : TabNames.Available;
        PlanSummaryText = plan.Items.Count == 0
            ? (!HasOnlineUpdateCheck ? "Online check hasn't run yet."
                : ShowCheckFailedBanner ? "No updates found, but some checks did not finish."
                : "All checked managers are up to date.")
            : $"{plan.ApprovedCount} ready · {plan.DeferredCount} paused · {plan.SkippedCount} held" +
              (plan.OptionalDriverCount > 0 ? $" · {plan.OptionalDriverCount} optional" : string.Empty);
    }

    private MaintenancePlan BuildPlan(DeviceScanSnapshot snapshot) => UpdatePlanner.BuildPlan(
        snapshot, _db.GetUpdateChoices(), _getExclusions().ToList(), _db.GetPinnedPackages(), _db.GetSkippedVersions(), holds: _db.GetUpdateHoldRules());

    [RelayCommand]
    private void TryUpdateAgain(PendingUpdateItem? item)
    {
        if (item is null) return;
        _db.ClearUpdateFailures(item.Source, item.Id);
        RebuildPlan();
        Notify($"{item.Name} is back in the list of ready updates.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void SkipThisVersion(PendingUpdateItem? item)
    {
        if (item is null || string.IsNullOrWhiteSpace(item.Id) || string.IsNullOrWhiteSpace(item.AvailableVersion)) return;
        _db.SkipPackageVersion(new SkippedVersionRecord
        {
            Source = item.Source,
            PackageId = item.Id,
            SkippedVersion = item.AvailableVersion,
            SkippedUtc = DateTimeOffset.UtcNow
        });
        RebuildPlan();
        Notify($"Skipped {item.Name} v{item.AvailableVersion} until a newer release.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void UnskipVersion(SkippedVersionRecord? record)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.Source) || string.IsNullOrWhiteSpace(record.PackageId)) return;
        _db.ClearSkippedVersion(record.Source, record.PackageId);
        RebuildPlan();
        Notify($"Removed skip rule for {record.PackageId}.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void UnpinPackage(PinnedPackageRecord? record)
    {
        if (record is null || string.IsNullOrWhiteSpace(record.Source) || string.IsNullOrWhiteSpace(record.PackageId)) return;
        _db.UnpinPackage(record.Source, record.PackageId);
        _onPinnedChanged?.Invoke();
        RebuildPlan();
        Notify($"Unpinned {record.PackageId}.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void OpenPackagePage(PendingUpdateItem? item)
    {
        if (!ShellLauncher.OpenHttpsUrl(item?.PageUrl, out var error))
        {
            Notify(error ?? "No web page is known for this package.", ToastSeverity.Info);
        }
    }

    [RelayCommand]
    private void PinFromPlan(PendingUpdateItem? item)
    {
        if (item is null || string.IsNullOrWhiteSpace(item.Id)) return;
        _db.PinPackage(new PinnedPackageRecord
        {
            Source = item.Source,
            PackageId = item.Id,
            PinnedVersion = item.CurrentVersion,
            PinnedUtc = DateTimeOffset.UtcNow,
            Reason = "Pinned from Updates"
        });
        _onPinnedChanged?.Invoke();
        RebuildPlan();
        Notify($"Pinned {item.Name} at {item.CurrentVersion}.", ToastSeverity.Info);
    }

    [RelayCommand]
    private void ExcludeFromPlan(string? packageId)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return;
        _addExclusion(packageId);
        RebuildPlan();
    }

    [RelayCommand]
    private void DismissExecutionTimeline() => ShowExecutionTimeline = false;

    [RelayCommand]
    private void CancelBatch()
    {
        try
        {
            _batchCts?.Cancel();
            LiveProgressHeadline = "Canceling remaining updates…";
        }
        catch (ObjectDisposedException)
        {
            // Quiet: the update has already finished
        }
    }

    [RelayCommand]
    private async Task ApplyUpdatePlanAsync()
    {
        if (_snapshot is null) return;
        var fullPlan = BuildPlan(_snapshot);

        // Only rows the user can see and has checked are updated; a search that hides everything updates nothing
        var selectedKeys = new HashSet<string>(
            FilteredPlanRows.Where(r => r.CanSelect && r.IsSelected).Select(r => r.Key),
            StringComparer.OrdinalIgnoreCase);
        var plan = new MaintenancePlan
        {
            Choices = fullPlan.Choices,
            Items = fullPlan.Items.Select(item => ApplySelection(item, selectedKeys.Contains($"{item.Update.Source}:{item.Update.Id}"))).ToList()
        };

        var approvedCount = plan.Items.Count(i => i.Disposition == PlanItemDisposition.WillUpdate);
        if (approvedCount == 0)
        {
            Notify("Select at least one ready update to install.", ToastSeverity.Info);
            return;
        }

        var adminCount = plan.Items.Count(i => i.Disposition == PlanItemDisposition.WillUpdate && i.Update.SuggestedBrokerAction.HasValue);
        var driverCount = plan.Items.Count(i => i.Disposition == PlanItemDisposition.WillUpdate && IsDriver(i.Update));
        var openApps = await DescribeOpenAppsAsync([.. plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).Select(i => i.Update)]);
        var spec = new ActionConfirmationSpec
        {
            Title = $"Update {approvedCount} Selected Package(s)",
            Target = $"{approvedCount} update(s)",
            Safety = SafetyClassification.PotentiallyDisruptive,
            WhatChanges = "Updates all selected packages using their owning package managers, then compares each installed version with the expected one. If any update needs Admin permission, a Windows restore point is requested first." + openApps + DescribeDriverChange(driverCount) + DescribeStartCheck(),
            WhatStaysUntouched = "Your personal files, documents, and paused/unchecked apps stay untouched.",
            ElevationNote = DescribeAdminNeed(adminCount, approvedCount),
            AdminPromptNote = adminCount > 0 ? AdminPrompt.ForHelper() : null,
            UndoNote = "Rollback versions are recorded in Recovery → Rollback History." + (driverCount > 0 ? $" {DriverUndoNote}" : string.Empty),
            ConfirmVerb = $"Update {approvedCount} Now",
            IsDestructive = false
        };

        var confirmed = _onConfirmSpec is not null
            ? await _onConfirmSpec(spec)
            : await _confirmAction(spec.Title, spec.Target, spec.Safety, spec.WhatChanges);

        if (!confirmed)
        {
            Notify("Batch update canceled.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        _batchCts = new CancellationTokenSource();
        LiveTimelineItems.Clear();
        IsBatchExecuting = true;
        CanApplyUpdates = false;
        ShowExecutionTimeline = true;
        LiveProgressPercent = 4;
        LiveProgressHeadline = $"Preparing {approvedCount} update(s)…";

        try
        {
            var report = await _executor.ExecutePlanAsync(plan, evt => Dispatcher.UIThread.Post(() =>
            {
                if (evt.TotalCount > 0 && evt.CurrentIndex > 0)
                {
                    var completedOffset = evt.State is "Succeeded" or "Failed" or "Skipped" ? evt.CurrentIndex : evt.CurrentIndex - 0.5;
                    LiveProgressPercent = Math.Clamp((completedOffset / evt.TotalCount) * 100.0, 5, 98);
                }

                LiveProgressHeadline = evt.State switch
                {
                    "Starting" when evt.CurrentIndex > 0 && evt.TotalCount > 0 =>
                        $"Updating {evt.CurrentIndex} of {evt.TotalCount} · {evt.PackageName}…",
                    "Closing" => evt.Detail,
                    "Succeeded" when evt.TotalCount > 0 =>
                        $"Updated {evt.CurrentIndex} of {evt.TotalCount} · {evt.PackageName}",
                    "Failed" when evt.TotalCount > 0 =>
                        $"Issue on {evt.CurrentIndex} of {evt.TotalCount} · {evt.PackageName}",
                    _ => LiveProgressHeadline
                };

                LiveTimelineItems.Insert(0, new LiveUpdateTimelineItem
                {
                    TimestampText = DateTime.Now.ToString("h:mm:ss tt"),
                    PackageName = evt.PackageName,
                    Source = evt.Source,
                    State = evt.State,
                    Detail = evt.Detail
                });
            }), CurrentSafeguards(), _batchCts.Token);

            ViewModelHelpers.ReplaceCollection(BatchExecutionItems, report.Items);
            if (report.SafetyBlockedReason is not null)
            {
                LiveProgressHeadline = report.SafetyBlockedReason;
                LastBatchSummaryText = report.SafetyBlockedReason;
                Notify(report.SafetyBlockedReason, ToastSeverity.Error);
                return;
            }

            LiveProgressPercent = 100;
            var unconfirmed = report.Items.Count(i => i.Outcome == "Succeeded" && !i.Verified);
            LastBatchSummaryText = BuildBatchSummary(report, unconfirmed);
            LiveProgressHeadline = LastBatchSummaryText;
            await _refreshScan();
            Notify(LastBatchSummaryText, SeverityOf(report, unconfirmed));
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("Updates", "The person stopped the updates");
            LiveProgressHeadline = "Batch update canceled.";
            Notify("Batch update canceled.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "The updates failed", ex);
            LiveProgressHeadline = $"Update error: {ex.Message}";
            Notify(LiveProgressHeadline, ToastSeverity.Error);
        }
        finally
        {
            _batchCts?.Dispose();
            _batchCts = null;
            IsBatchExecuting = false;
            RecalculateSelectedCounts();
            _releaseBusy();
        }
    }

    private const string DriverUndoNote = "For a driver: Device Manager → the device → Properties → Driver → Roll Back Driver, or the restore point.";

    private static bool IsDriver(PendingUpdateItem update) => update.SuggestedBrokerAction == BrokerActionId.WindowsDriverInstall;

    private static MaintenancePlanItem ApplySelection(MaintenancePlanItem item, bool ticked)
    {
        var selectable = item.Disposition is PlanItemDisposition.WillUpdate or PlanItemDisposition.OptionalDriver;
        if (!selectable || (ticked && item.Disposition == PlanItemDisposition.WillUpdate)) return item;
        return new MaintenancePlanItem
        {
            Order = item.Order,
            Update = item.Update,
            Disposition = ticked ? PlanItemDisposition.WillUpdate : PlanItemDisposition.ExcludedByUser,
            Reason = ticked ? "Driver ticked by the user" : "Unchecked for this batch"
        };
    }

    private string DescribeDriverChange(int driverCount)
    {
        if (driverCount == 0) return string.Empty;
        var restore = _snapshot?.RecoveryInfo.SystemRestoreEnabled == false
            ? " System Restore is off, so there will be no restore point: use Hardware → Back Up Drivers first."
            : string.Empty;
        return $" {driverCount} device driver(s) will be replaced with the version Windows Update offers. The screen, sound or network may cut out briefly.{restore}";
    }

    internal static string DescribeAdminNeed(int adminCount, int total) =>
        adminCount == 0
            ? "LocalGuard needs no Windows Admin permission for this. An app's own installer may still ask."
            : adminCount == total
                ? "Requires Windows Admin permission (1 prompt)."
                : $"{adminCount} of {total} updates need Windows Admin permission: 1 prompt for all of them. The others run without it.";

    private UpdateSafeguards CurrentSafeguards() => new(SystemRestoreEnabled: _snapshot?.RecoveryInfo.SystemRestoreEnabled, CloseOpenApps: CloseOpenApps, OpenToTest: OpenToTest, GoBackWhenBroken: GoBackWhenBroken);

    private static bool IsSucceeded(BatchExecutionItem result) => string.Equals(result.Outcome, "Succeeded", StringComparison.OrdinalIgnoreCase);

    /// <summary>What the page says after one app was updated.</summary>
    internal static (string Headline, string Message, ToastSeverity Severity) DescribeResult(PendingUpdateItem item, BatchExecutionItem result)
    {
        if (result.WentBack) return ($"{item.Name} did not start and got the old version back", result.Details, ToastSeverity.Warning);
        if (string.Equals(result.Outcome, "Failed", StringComparison.OrdinalIgnoreCase)) return ($"Could not update {item.Name}", $"Could not update {item.Name}: {result.Details}", ToastSeverity.Error);
        if (!IsSucceeded(result))
        {
            var isOwnChoice = string.Equals(result.Outcome, "Cancelled", StringComparison.OrdinalIgnoreCase);
            return ($"{item.Name} was not updated", $"{item.Name} was not updated: {result.Details}", isOwnChoice ? ToastSeverity.Info : ToastSeverity.Warning);
        }

        if (result.NeedsRestart) return ($"Restart the PC to finish the update of {item.Name}", $"{item.Name} is updated. Restart the PC to finish it.", ToastSeverity.Warning);
        if (!result.Verified) return ($"Could not confirm the update of {item.Name}", $"{item.Name}: {result.Details}", ToastSeverity.Warning);
        return result.NeedsReopen
            ? ($"Updated {item.Name} to {item.AvailableVersion}", $"Updated {item.Name} to {item.AvailableVersion}. The old version is still running: close it and open it again.", ToastSeverity.Warning)
            : ($"Updated {item.Name} to {item.AvailableVersion}", $"Updated {item.Name} to {item.AvailableVersion}.", ToastSeverity.Success);
    }

    /// <summary>Only a run that leaves nothing to do for the person is simply done.</summary>
    internal static ToastSeverity SeverityOf(BatchExecutionReport report, int unconfirmed) =>
        report.FailedCount > 0 || report.SkippedCount > 0 || report.CancelledCount > 0 || unconfirmed > 0 || report.SafetyWarnings.Count > 0 || report.Items.Exists(i => i.NeedsRestart || i.NeedsReopen) ? ToastSeverity.Warning : ToastSeverity.Success;

    internal static string BuildBatchSummary(BatchExecutionReport report, int unconfirmed)
    {
        var parts = new List<string> { $"{report.SucceededCount} updated" };
        if (unconfirmed > 0) parts.Add($"{unconfirmed} not confirmed");
        var reopen = report.Items.Where(i => i.NeedsReopen).Select(i => i.Name).ToList();
        if (reopen.Count > 0) parts.Add($"{reopen.Count} to close and open again ({string.Join(", ", reopen)})");
        var restart = report.Items.Where(i => i.NeedsRestart).Select(i => i.Name).ToList();
        if (restart.Count > 0) parts.Add($"{restart.Count} to finish by restarting the PC ({string.Join(", ", restart)})");
        var wentBack = report.Items.Where(i => i.WentBack).Select(i => i.Name).ToList();
        if (wentBack.Count > 0) parts.Add($"{wentBack.Count} did not start and got the old version back ({string.Join(", ", wentBack)})");
        if (report.FailedCount > wentBack.Count) parts.Add($"{report.FailedCount - wentBack.Count} failed");
        if (report.CancelledCount > 0) parts.Add($"{report.CancelledCount} canceled");
        if (report.DeferredCount > 0) parts.Add($"{report.DeferredCount} paused");
        if (report.SkippedCount > 0) parts.Add($"{report.SkippedCount} not updated ({string.Join(", ", report.Items.Where(i => i.Outcome == "Skipped").Select(i => i.Name))})");
        if (report.LeftForLaterCount > 0) parts.Add($"{report.LeftForLaterCount} left for later");
        var summary = $"Finished {report.CompletedUtc.ToLocalTime():MMM d, h:mm tt}: {string.Join(", ", parts)}.";
        return report.SafetyWarnings.Count > 0 ? $"{summary} {string.Join(" ", report.SafetyWarnings)}" : summary;
    }

    [RelayCommand]
    private async Task UpgradePendingPackageAsync(PendingUpdateItem? item)
    {
        if (item is null) return;
        if (item.IsBlockedByRunningProcess)
        {
            Notify($"Paused '{item.Name}': {item.BlockingReason}", ToastSeverity.Warning);
            return;
        }

        var isDriver = IsDriver(item);
        var openApps = await DescribeOpenAppsAsync([item]);
        var spec = new ActionConfirmationSpec
        {
            Title = $"Update {item.Name}",
            Target = isDriver ? "Driver from Windows Update" : $"{item.CurrentVersion} → {item.AvailableVersion} ({item.Source})",
            Safety = item.RequiresElevation ? SafetyClassification.Elevated : SafetyClassification.Routine,
            WhatChanges = isDriver
                ? $"Installs {item.Name} after requesting a restore point, then asks Windows whether it is installed.{DescribeDriverChange(1)}"
                : $"Updates {item.Name} to version {item.AvailableVersion} and compares the installed version afterward.{openApps}{DescribeStartCheck()}",
            ElevationNote = DescribeAdminNeed(item.SuggestedBrokerAction.HasValue ? 1 : 0, 1),
            AdminPromptNote = item.SuggestedBrokerAction.HasValue ? AdminPrompt.ForHelper() : null,
            UndoNote = isDriver ? DriverUndoNote : "Rollback version is saved in Recovery → Rollback History when supported.",
            ConfirmVerb = isDriver ? "Install Driver" : $"Update to {item.AvailableVersion}",
            IsDestructive = false
        };

        var confirmed = _onConfirmSpec is not null
            ? await _onConfirmSpec(spec)
            : await _confirmAction(spec.Title, spec.Target, spec.Safety, spec.WhatChanges);

        if (!confirmed)
        {
            Notify($"Canceled update for {item.Name}.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        LiveTimelineItems.Clear();
        IsBatchExecuting = true;
        CanApplyUpdates = false;
        ShowExecutionTimeline = true;
        LiveProgressPercent = 35;
        LiveProgressHeadline = $"Updating {item.Name} ({item.CurrentVersion} → {item.AvailableVersion})…";
        LiveTimelineItems.Add(new LiveUpdateTimelineItem
        {
            TimestampText = DateTime.Now.ToString("h:mm:ss tt"),
            PackageName = item.Name,
            Source = item.Source,
            State = "Starting",
            Detail = $"Updating {item.CurrentVersion} → {item.AvailableVersion}"
        });

        try
        {
            var execItem = await _executor.UpgradeSingleItemAsync(item, CurrentSafeguards(), CancellationToken.None);
            BatchExecutionItems.Insert(0, execItem);
            LiveProgressPercent = 100;
            LiveTimelineItems.Insert(0, new LiveUpdateTimelineItem
            {
                TimestampText = DateTime.Now.ToString("h:mm:ss tt"),
                PackageName = item.Name,
                Source = item.Source,
                State = execItem.Outcome,
                Detail = execItem.Details
            });

            var (headline, message, severity) = DescribeResult(item, execItem);
            LiveProgressHeadline = headline;
            if (IsSucceeded(execItem)) await _refreshScan();
            else RebuildPlan(); // a third failure in a row moves it out of the ready list
            Notify(message, severity);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "An update failed", ex);
            LiveProgressHeadline = $"Update error · {item.Name}";
            Notify($"Update error for {item.Name}: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            IsBatchExecuting = false;
            RecalculateSelectedCounts();
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task RunWindowsUpdateInstallAsync()
    {
        try
        {
            await _runBroker(BrokerActionId.WindowsUpdateInstall, null, "Install pending Windows OS and security updates");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "Windows Update failed", ex);
            Notify($"Windows Update error: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task RunWslUpdateAsync()
    {
        try
        {
            await _runBroker(BrokerActionId.WslUpdate, null, "WSL kernel update");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "The WSL update failed", ex);
            Notify($"WSL update error: {ex.Message}", ToastSeverity.Error);
        }
    }

    private void Notify(string message, ToastSeverity severity)
    {
        if (_onNotify is not null)
            _onNotify(message, severity);
        else
            _setShellStatus(message);
    }

    public void Dispose()
    {
        _batchCts?.Cancel();
        _batchCts?.Dispose();
        _batchCts = null;
    }
}
