using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed partial class CacheFootprintRowViewModel : ObservableObject
{
    private readonly Action _onSelectionChanged;

    public CacheFootprintItem Item { get; }
    public string CategoryId => Item.CategoryId;
    public string Category => Item.Category;
    public string Path => Item.Path;
    public double? SizeMb => Item.SizeMb;
    public bool IsSafeCache => Item.IsSafeCache;
    public SafetyClassification RiskLevel => Item.RiskLevel;
    public bool CanSelect => Item.IsSafeCache;

    [ObservableProperty] private bool _isSelectedForCleanup;

    public CacheFootprintRowViewModel(CacheFootprintItem item, Action onSelectionChanged)
    {
        Item = item;
        _onSelectionChanged = onSelectionChanged;
        _isSelectedForCleanup = item.IsSafeCache && item.IsSelectedForCleanup && item.SizeMb > 0.05;
    }

    partial void OnIsSelectedForCleanupChanged(bool value)
    {
        Item.IsSelectedForCleanup = value;
        _onSelectionChanged();
    }
}

public sealed partial class DiagnosticsViewModel : ObservableObject
{
    private readonly SafeCacheCleaner _cacheCleaner;
    private readonly PathRepairService _pathRepair;
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;
    private readonly Func<BrokerBatchRequest, Action<BrokerStreamEvent>?, Task<BrokerBatchResult>>? _executeBrokerBatch;
    private readonly Func<BrokerActionId, string?, string, Task<BrokerResult>>? _executeBrokerWithResult;
    private readonly Func<ActionConfirmationSpec, Task<bool>>? _onConfirmSpec;
    private readonly Action<string, ToastSeverity>? _onNotify;

    [ObservableProperty] private bool _hasScanned;
    [ObservableProperty] private string _reclaimableCacheText = "0 MB";
    [ObservableProperty] private string _selectedCacheCleanupSummaryText = "0 MB selected";
    [ObservableProperty] private string _cleanPrimaryButtonLabel = "Clean Selected";
    [ObservableProperty] private bool _canCleanCaches;
    [ObservableProperty] private bool _includeSystemCleanup;
    [ObservableProperty] private string _emptyCachesLabel = "Empty caches (0)";
    [ObservableProperty] private bool _hasEmptyCaches;
    [ObservableProperty] private string _userPathPreviewText = "Check User PATH for duplicate or missing folders.";
    [ObservableProperty] private bool _hasUserPathBackup;
    [ObservableProperty] private string _knowledgeGraphSummaryText = string.Empty;
    [ObservableProperty] private string _knowledgeGraphSearchQuery = string.Empty;
    [ObservableProperty] private bool _hasKnowledgeGraphSearchQuery;
    [ObservableProperty] private string _selectedGraphCategory = "All";
    [ObservableProperty] private int _graphNodesCount;
    [ObservableProperty] private int _graphEdgesCount;
    [ObservableProperty] private int _graphWarningsCount;
    [ObservableProperty] private bool _isTechnicalMode;
    [ObservableProperty] private string _activeSubView = "Cache";

    // Inline System Repair status/output panel (eliminates 10-minute black box!)
    [ObservableProperty] private bool _showRepairOutput;
    [ObservableProperty] private bool _isRepairRunning;
    [ObservableProperty] private string _repairStatusTitle = string.Empty;
    [ObservableProperty] private string _repairStatusSummary = string.Empty;
    [ObservableProperty] private string _repairStatusOutput = string.Empty;
    [ObservableProperty] private bool _repairLastSucceeded = true;

    public ObservableCollection<PathDuplicate> DuplicatePathEntries { get; } = [];
    public ObservableCollection<CommandShadow> CommandShadows { get; } = [];
    public ObservableCollection<string> MissingPathDirs { get; } = [];
    public ObservableCollection<string> UserPathRemovedPreview { get; } = [];
    public ObservableCollection<RunningLockProcess> RunningLockProcesses { get; } = [];
    public ObservableCollection<BrokenEnvVar> BrokenEnvVars { get; } = [];
    public ObservableCollection<CacheFootprintItem> CacheFootprints { get; } = [];
    public ObservableCollection<CacheFootprintRowViewModel> NonEmptyCacheRows { get; } = [];
    public ObservableCollection<CacheFootprintRowViewModel> EmptyCacheRows { get; } = [];
    public ObservableCollection<CleanupHistoryRecord> CleanupHistory { get; } = [];
    public ObservableCollection<AdapterHealthRecord> AdapterDiagnostics { get; } = [];
    public ObservableCollection<KnowledgeNode> FilteredKnowledgeGraphNodes { get; } = [];
    public ObservableCollection<KnowledgeEdge> KnowledgeGraphEdges { get; } = [];
    public ObservableCollection<RuntimeCompatibilityWarning> CompatibilityWarnings { get; } = [];

    public DiagnosticsViewModel(
        SafeCacheCleaner cacheCleaner,
        PathRepairService pathRepair,
        LocalGuardDb db,
        Func<BrokerActionId, string?, string, Task> runBroker,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        Func<BrokerBatchRequest, Action<BrokerStreamEvent>?, Task<BrokerBatchResult>>? executeBrokerBatch = null,
        Func<BrokerActionId, string?, string, Task<BrokerResult>>? executeBrokerWithResult = null,
        Func<ActionConfirmationSpec, Task<bool>>? onConfirmSpec = null,
        Action<string, ToastSeverity>? onNotify = null)
    {
        _cacheCleaner = cacheCleaner;
        _pathRepair = pathRepair;
        _db = db;
        _runBroker = runBroker;
        _confirmAction = confirmAction;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
        _executeBrokerBatch = executeBrokerBatch;
        _executeBrokerWithResult = executeBrokerWithResult;
        _onConfirmSpec = onConfirmSpec;
        _onNotify = onNotify;

        RefreshUserPathPreviewInternal();
        ReloadCleanupHistory();
    }

    partial void OnIncludeSystemCleanupChanged(bool value) => RecalculateSelectedCaches();

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        HasScanned = true;
        ReclaimableCacheText = $"{MbToHumanSizeConverter.FormatMb(snapshot.Diagnostics.TotalReclaimableCacheMb)} safe cache";

        ViewModelHelpers.ReplaceCollection(DuplicatePathEntries, snapshot.Diagnostics.DuplicatePathEntries);
        ViewModelHelpers.ReplaceCollection(CommandShadows, snapshot.Diagnostics.CommandShadows);
        ViewModelHelpers.ReplaceCollection(MissingPathDirs, snapshot.Diagnostics.MissingPathDirectories);
        ViewModelHelpers.ReplaceCollection(RunningLockProcesses, snapshot.Diagnostics.RunningLockProcesses);
        ViewModelHelpers.ReplaceCollection(BrokenEnvVars, snapshot.Diagnostics.BrokenEnvVars);
        ViewModelHelpers.ReplaceCollection(CacheFootprints, snapshot.Diagnostics.CacheFootprints);
        ViewModelHelpers.ReplaceCollection(AdapterDiagnostics, snapshot.AdapterDiagnostics);

        // Sort largest-first; isolate 0 MB empty caches inside collapsed expander
        var nonZero = snapshot.Diagnostics.CacheFootprints
            .Where(c => c.SizeMb is null or > 0.05)
            .OrderByDescending(c => c.IsSafeCache)
            .ThenByDescending(c => c.SizeMb)
            .Select(c => new CacheFootprintRowViewModel(c, RecalculateSelectedCaches))
            .ToList();

        var empty = snapshot.Diagnostics.CacheFootprints
            .Where(c => c.SizeMb <= 0.05)
            .Select(c => new CacheFootprintRowViewModel(c, RecalculateSelectedCaches))
            .ToList();

        ViewModelHelpers.ReplaceCollection(NonEmptyCacheRows, nonZero);
        ViewModelHelpers.ReplaceCollection(EmptyCacheRows, empty);
        HasEmptyCaches = empty.Count > 0;
        EmptyCachesLabel = $"Empty caches ({empty.Count})";

        RecalculateSelectedCaches();
        RefreshUserPathPreviewInternal();
        ReloadCleanupHistory();
    }

    public void RecalculateSelectedCaches()
    {
        var selected = NonEmptyCacheRows.Concat(EmptyCacheRows)
            .Where(r => r.IsSafeCache && r.IsSelectedForCleanup)
            .ToList();
        var selectedMb = selected.Sum(r => r.SizeMb) ?? 0;
        var formatted = MbToHumanSizeConverter.FormatMb(selectedMb);

        SelectedCacheCleanupSummaryText = selected.Count == 0
            ? (IncludeSystemCleanup ? "Windows system cleanup selected" : "0 MB selected")
            : $"{formatted} selected across {selected.Count} cache(s)";

        CanCleanCaches = selected.Count > 0 || (IncludeSystemCleanup && OperatingSystem.IsWindows());
        CleanPrimaryButtonLabel = selected.Count > 0
            ? $"Clean Selected ({formatted})"
            : IncludeSystemCleanup ? "Clean System Temp" : "Clean Selected";
    }

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    [RelayCommand]
    private void DismissRepairOutput() => ShowRepairOutput = false;

    public void ReloadCleanupHistory() =>
        ViewModelHelpers.ReplaceCollection(CleanupHistory, _db.GetRecentCleanupHistory(25));

    [RelayCommand]
    public Task CleanSafeCachesAsync() => CleanSelectedOrUnifiedAsync();

    [RelayCommand]
    private async Task RunUnifiedMaintenanceCleanupAsync() =>
        await CleanSelectedOrUnifiedAsync(forceIncludeSystem: true).ConfigureAwait(false);

    private async Task<bool> CleanSelectedOrUnifiedAsync(bool forceIncludeSystem = false)
    {
        var includeSys = (IncludeSystemCleanup || forceIncludeSystem) && OperatingSystem.IsWindows();
        var selectedRows = NonEmptyCacheRows.Concat(EmptyCacheRows)
            .Where(r => r.IsSafeCache && r.IsSelectedForCleanup)
            .ToList();
        var selectedIds = selectedRows
            .Select(r => r.CategoryId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .ToList();

        if (selectedIds.Count == 0 && CacheFootprints.Count > 0 && !includeSys)
        {
            Notify("Select at least one cache to clean.", ToastSeverity.Info);
            return true;
        }

        var selectedMb = selectedRows.Sum(r => r.SizeMb) ?? 0;
        var targetLabel = includeSys
            ? $"{selectedIds.Count} user cache(s) ({MbToHumanSizeConverter.FormatMb(selectedMb)}) + Windows Temp & outdated update files"
            : $"{selectedIds.Count} safe cache(s) ({MbToHumanSizeConverter.FormatMb(selectedMb)})";

        var spec = new ActionConfirmationSpec
        {
            Title = includeSys ? "Clean Selected Caches & System Files" : "Clean Safe Caches",
            Target = targetLabel,
            Safety = includeSys ? SafetyClassification.Elevated : SafetyClassification.Routine,
            WhatChanges = includeSys
                ? "Removes selected temporary download caches, then runs Windows Temp and Component Store cleanup in ONE Admin session."
                : "Deletes only selected temporary files and re-downloadable package caches.",
            WhatStaysUntouched = "Your apps, settings, browser logins, and personal documents are never modified.",
            ElevationNote = includeSys
                ? "Requires 1 Windows Admin prompt · Est. 2–5 min"
                : "Runs as standard user (no Admin prompt) · Est. 5–20 sec",
            AdminPromptNote = includeSys ? AdminPrompt.ForHelper() : null,
            UndoNote = "Caches re-download automatically if ever needed again.",
            ConfirmVerb = selectedMb > 0.05 ? $"Clean {MbToHumanSizeConverter.FormatMb(selectedMb)}" : "Clean Now",
            IsDestructive = false
        };

        var confirmed = _onConfirmSpec is not null
            ? await _onConfirmSpec(spec)
            : await _confirmAction(spec.Title, spec.Target, SafetyClassification.PotentiallyDisruptive, spec.WhatChanges);
        if (!confirmed)
        {
            Notify("Cleanup canceled.", ToastSeverity.Info);
            return false;
        }

        if (!_tryAcquireBusy()) return false;
        var summaryParts = new List<string>();
        try
        {
            if (selectedIds.Count > 0)
            {
                var (_, _, summary) = await _cacheCleaner.CleanSelectedCachesAsync(selectedIds);
                summaryParts.Add(summary);
            }
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Diagnostics", "The cache cleanup failed", ex);
            Notify($"Cache cleanup failed: {ex.Message}", ToastSeverity.Error);
            _releaseBusy();
            return false;
        }
        finally
        {
            _releaseBusy();
        }

        // Run elevated system cleanup in ONE single-UAC batch session (never 2 separate UAC prompts!)
        if (includeSys)
        {
            var batchReq = new BrokerBatchRequest
            {
                Steps =
                [
                    new BrokerBatchStep
                    {
                        StepId = "cleanup-win-temp",
                        Action = BrokerActionId.CleanupWindowsTempAndDeliveryOpt,
                        DisplayName = "Clean Windows Temp & Delivery Optimization",
                        Reason = "Consolidated system cleanup"
                    },
                    new BrokerBatchStep
                    {
                        StepId = "cleanup-dism-store",
                        Action = BrokerActionId.DismStartComponentCleanup,
                        DisplayName = "Remove Outdated Windows Update Files",
                        Reason = "Consolidated system cleanup"
                    }
                ]
            };

            if (_executeBrokerBatch is not null)
            {
                var batchRes = await _executeBrokerBatch(batchReq, null);
                summaryParts.Add(batchRes.Succeeded
                    ? "Windows system cleanup finished."
                    : "System cleanup could not finish (check Activity → Audit Trail).");
            }
            else
            {
                await _runBroker(BrokerActionId.CleanupWindowsTempAndDeliveryOpt, null, "Clean aged Windows Temp & Delivery Optimization");
                await _runBroker(BrokerActionId.DismStartComponentCleanup, null, "DISM component store cleanup");
            }
        }

        await _refreshScan();
        ReloadCleanupHistory();
        _onHistoryChanged();
        var finalMsg = string.Join(" · ", summaryParts.Where(s => !string.IsNullOrWhiteSpace(s)));
        Notify(string.IsNullOrWhiteSpace(finalMsg) ? "Cleanup completed." : finalMsg, ToastSeverity.Success);
        return true;
    }

    [RelayCommand]
    private void PreviewUserPath()
    {
        RefreshUserPathPreviewInternal();
        Notify(UserPathPreviewText, ToastSeverity.Info);
    }

    [RelayCommand]
    private async Task CleanUserPathAsync()
    {
        var spec = new ActionConfirmationSpec
        {
            Title = "Clean User PATH",
            Target = "Your User PATH variable",
            Safety = SafetyClassification.PotentiallyDisruptive,
            WhatChanges = "Removes duplicate and non-existent folders from your User PATH only.",
            WhatStaysUntouched = "System-wide Machine PATH is never modified. Valid folders stay in exact order.",
            ElevationNote = "Runs as standard user (no Admin prompt).",
            UndoNote = "Automatic backup saved — click Restore anytime to undo.",
            ConfirmVerb = "Clean PATH"
        };

        var confirmed = _onConfirmSpec is not null
            ? await _onConfirmSpec(spec)
            : await _confirmAction(spec.Title, "HKCU\\Environment\\Path", SafetyClassification.PotentiallyDisruptive, spec.WhatChanges);
        if (!confirmed)
        {
            Notify("User PATH cleanup canceled.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            var (ok, summary) = _pathRepair.ApplyUserPathCleanup();
            RefreshUserPathPreviewInternal();
            _onHistoryChanged();
            if (ok) await _refreshScan();
            Notify(summary, ok ? ToastSeverity.Success : ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Diagnostics", "The PATH cleanup failed", ex);
            Notify($"User PATH cleanup failed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task RestoreUserPathAsync()
    {
        var confirmed = await _confirmAction(
            "Restore Previous User PATH",
            "Your User PATH variable",
            SafetyClassification.PotentiallyDisruptive,
            "Restores User PATH from the most recent LocalGuard backup.");
        if (!confirmed)
        {
            Notify("User PATH restore canceled.", ToastSeverity.Info);
            return;
        }

        if (!_tryAcquireBusy()) return;
        try
        {
            var (ok, summary) = _pathRepair.RestorePreviousUserPath();
            RefreshUserPathPreviewInternal();
            _onHistoryChanged();
            if (ok) await _refreshScan();
            Notify(summary, ok ? ToastSeverity.Success : ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Diagnostics", "The old PATH could not be put back", ex);
            Notify($"User PATH restore failed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _releaseBusy();
        }
    }

    private void RefreshUserPathPreviewInternal()
    {
        HasUserPathBackup = _pathRepair.HasBackup();
        var preview = _pathRepair.PreviewUserPathCleanup();
        if (!preview.Supported)
        {
            UserPathPreviewText = "Automatic User PATH cleanup is available on Windows.";
            ViewModelHelpers.ReplaceCollection(UserPathRemovedPreview, preview.RemovedEntries);
            return;
        }

        UserPathPreviewText = preview.DuplicatesRemoved == 0 && preview.MissingRemoved == 0
            ? "Your User PATH is clean (0 duplicates, 0 missing folders)."
            : $"Found {preview.DuplicatesRemoved} duplicate(s) and {preview.MissingRemoved} missing folder(s) in your User PATH.";
        ViewModelHelpers.ReplaceCollection(UserPathRemovedPreview, preview.RemovedEntries);
    }

    private async Task RunRepairToolAsync(BrokerActionId action, string friendlyTitle)
    {
        ShowRepairOutput = true;
        IsRepairRunning = true;
        RepairStatusTitle = friendlyTitle;
        RepairStatusSummary = "Running… this may take a few minutes. Please keep this window open.";
        RepairStatusOutput = string.Empty;
        RepairLastSucceeded = true;

        try
        {
            if (_executeBrokerWithResult is not null)
            {
                var res = await _executeBrokerWithResult(action, null, friendlyTitle);
                var isCanceledBeforeRun = !res.Succeeded &&
                    string.IsNullOrWhiteSpace(res.RedactedOutput) &&
                    res.Summary.Contains("cancel", StringComparison.OrdinalIgnoreCase);

                if (isCanceledBeforeRun)
                {
                    ShowRepairOutput = false;
                    RepairStatusOutput = string.Empty;
                }
                else
                {
                    RepairLastSucceeded = res.Succeeded;
                    RepairStatusSummary = res.Succeeded
                        ? "Completed successfully."
                        : BrokerErrorTranslator.ToUserMessage(action, res.Summary);
                    RepairStatusOutput = string.IsNullOrWhiteSpace(res.RedactedOutput)
                        ? string.Empty
                        : res.RedactedOutput;
                }
            }
            else
            {
                await _runBroker(action, null, friendlyTitle);
                RepairStatusSummary = "Finished. Check Activity → Audit Trail for details.";
            }
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Diagnostics", "A repair failed", ex);
            RepairLastSucceeded = false;
            RepairStatusSummary = BrokerErrorTranslator.ToUserMessage(action, ex.Message);
        }
        finally
        {
            IsRepairRunning = false;
        }
    }

    [RelayCommand] private Task RunDismCheckHealthAsync() => RunRepairToolAsync(BrokerActionId.DismCheckHealth, "Quick System Image Check");
    [RelayCommand] private Task RunDismScanHealthAsync() => RunRepairToolAsync(BrokerActionId.DismScanHealth, "Deep System Image Scan");
    [RelayCommand] private Task RunDismRestoreHealthAsync() => RunRepairToolAsync(BrokerActionId.DismRestoreHealth, "Repair Windows System Image");
    [RelayCommand] private Task RunDismCleanupAsync() => RunRepairToolAsync(BrokerActionId.DismStartComponentCleanup, "Remove Outdated Update Files");
    [RelayCommand] private Task RunCleanupWindowsTempAsync() => RunRepairToolAsync(BrokerActionId.CleanupWindowsTempAndDeliveryOpt, "Clean Windows Temp Files");
    [RelayCommand] private Task RunOptimizeSystemDriveAsync() => RunRepairToolAsync(BrokerActionId.OptimizeSystemDrive, "Optimize System Drive (TRIM)");
    [RelayCommand] private Task RunSfcVerifyAsync() => RunRepairToolAsync(BrokerActionId.SfcVerifyOnly, "Verify Windows System Files");
    [RelayCommand] private Task RunSfcScanNowAsync() => RunRepairToolAsync(BrokerActionId.SfcScanNow, "Repair Windows System Files");

    private void Notify(string message, ToastSeverity severity)
    {
        if (_onNotify is not null)
            _onNotify(message, severity);
        else
            _setShellStatus(message);
    }
}
