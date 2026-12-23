using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed partial class SelectableEcosystemItem : ObservableObject
{
    private readonly Action _onSelectionChanged;

    public string Id { get; }
    public string DisplayName { get; }

    [ObservableProperty] private bool _isSelected;

    public SelectableEcosystemItem(string id, string displayName, Action onSelectionChanged)
    {
        Id = id;
        DisplayName = displayName;
        _onSelectionChanged = onSelectionChanged;
    }

    partial void OnIsSelectedChanged(bool value) => _onSelectionChanged();
}

public sealed partial class PipelineViewModel : ObservableObject, IDisposable
{
    private readonly ChronologicalPipelineEngine _pipeline;
    private readonly SafeCacheCleaner? _cacheCleaner;
    private readonly Func<int> _getRetention;
    private readonly Func<IReadOnlyList<string>> _getExclusions;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Action<DeviceScanSnapshot, SnapshotDiff?> _onScanProduced;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;
    private readonly Action<MaintenanceProfile> _onProfileChanged;

    private CancellationTokenSource? _cts;

    [ObservableProperty] private MaintenanceProfile _selectedProfile;
    [ObservableProperty] private bool _createRestorePointBeforeRun = true;
    [ObservableProperty] private bool _cleanSafeCachesAfterRun;
    [ObservableProperty] private bool _isPipelineRunning;
    [ObservableProperty] private string _pipelineStatusBanner = "Ready. Click Dry-Run for a read-only preview or Run Pipeline to apply updates in one Admin session.";
    [ObservableProperty] private string _selectedEcosystemSummaryText = "All supported ecosystems";
    [ObservableProperty] private string _activeSubTab = "Plan";
    [ObservableProperty] private string _planPreviewSummaryText = "Run Dry-Run to preview exact updates, pauses, and skips.";
    [ObservableProperty] private bool _hasReadyPlannedItems;

    [RelayCommand]
    private void SelectSubTab(string tab) => ActiveSubTab = tab;

    public ObservableCollection<SelectableEcosystemItem> EcosystemFilters { get; } = [];
    public ObservableCollection<PipelineStageState> PipelineStages { get; } = new(ChronologicalPipelineEngine.CreateInitialStages());
    public ObservableCollection<MaintenancePlanItem> PlannedItems { get; } = [];
    public ObservableCollection<PipelineLogEntry> PipelineLogs { get; } = [];
    public ObservableCollection<PipelineVerificationItem> VerificationItems { get; } = [];

    public PipelineViewModel(
        ChronologicalPipelineEngine pipeline,
        PackageAdapterRegistry registry,
        MaintenanceProfile initialProfile,
        Func<bool> getIncludeOnline,
        Func<int> getRetention,
        Func<IReadOnlyList<string>> getExclusions,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Action<DeviceScanSnapshot, SnapshotDiff?> onScanProduced,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        Action<MaintenanceProfile> onProfileChanged,
        SafeCacheCleaner? cacheCleaner = null)
    {
        _pipeline = pipeline;
        _cacheCleaner = cacheCleaner;
        _selectedProfile = initialProfile;
        _ = getIncludeOnline;
        _getRetention = getRetention;
        _getExclusions = getExclusions;
        _confirmAction = confirmAction;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _onScanProduced = onScanProduced;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
        _onProfileChanged = onProfileChanged;

        foreach (var adapter in registry.GetSupportedAdapters().OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            EcosystemFilters.Add(new SelectableEcosystemItem(adapter.Id, adapter.DisplayName, UpdateEcosystemFilterSummary));
        }
        UpdateEcosystemFilterSummary();
    }

    internal List<string> BuildSelectedSourcesFilter() =>
        EcosystemFilters.Where(e => e.IsSelected).Select(e => e.Id).ToList();

    private void UpdateEcosystemFilterSummary()
    {
        var count = EcosystemFilters.Count(e => e.IsSelected);
        SelectedEcosystemSummaryText = count == 0
            ? $"All {EcosystemFilters.Count} supported ecosystems"
            : $"{count} ecosystem filter(s) active";
    }

    [RelayCommand]
    private void SelectAllEcosystems()
    {
        foreach (var item in EcosystemFilters) item.IsSelected = true;
        UpdateEcosystemFilterSummary();
    }

    [RelayCommand]
    private void ClearEcosystemFilter()
    {
        foreach (var item in EcosystemFilters) item.IsSelected = false;
        UpdateEcosystemFilterSummary();
    }

    partial void OnSelectedProfileChanged(MaintenanceProfile value) => _onProfileChanged(value);

    [RelayCommand]
    private Task RunDryRunPipelineAsync() => ExecutePipelineAsync(dryRun: true);

    [RelayCommand]
    private Task RunFullSafePipelineAsync() => ExecutePipelineAsync(dryRun: false);

    [RelayCommand]
    private void CancelPipeline()
    {
        var cts = _cts;
        if (cts is null) return;
        try
        {
            cts.Cancel();
            PipelineStatusBanner = "Cancellation requested...";
        }
        catch (ObjectDisposedException)
        {
            // Quiet: the run has already finished
        }
    }

    [RelayCommand]
    private async Task RollbackVerificationItemAsync(PipelineVerificationItem? item)
    {
        if (item is null || IsPipelineRunning) return;
        var confirmed = await _confirmAction(
            "Rollback Package Version",
            $"[{item.Source}] {item.Name} -> {item.RollbackVersion}",
            SafetyClassification.PotentiallyDisruptive,
            "Downgrades this package to its pre-update version.");
        if (!confirmed)
        {
            PipelineStatusBanner = $"Rollback cancelled for {item.Name}.";
            return;
        }

        if (!_tryAcquireBusy()) return;
        IsPipelineRunning = true;
        PipelineStatusBanner = $"Rolling back {item.Name} to {item.RollbackVersion}...";
        try
        {
            var (ok, msg) = await _pipeline.RollbackPackageAsync(item);
            PipelineStatusBanner = msg;
            _setShellStatus(msg);
            if (ok)
            {
                var res = await _pipeline.RunAsync(new PipelineOptions
                {
                    IncludeOnlineChecks = false,
                    DryRun = true,
                    Profile = SelectedProfile,
                    MaxSnapshotsRetained = Math.Clamp(_getRetention(), 5, 200)
                });
                _onScanProduced(res.PreScanSnapshot, res.Diff);
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Pipeline", "The rollback failed", ex);
            PipelineStatusBanner = $"Rollback error: {ex.Message}";
            _setShellStatus(PipelineStatusBanner);
        }
        finally
        {
            IsPipelineRunning = false;
            _releaseBusy();
        }
    }

    private async Task ExecutePipelineAsync(bool dryRun)
    {
        if (IsPipelineRunning) return;

        if (!dryRun)
        {
            var confirmed = await _confirmAction(
                "Run Full Safe Maintenance Pipeline",
                $"Profile: {SelectedProfile}",
                SafetyClassification.Elevated,
                "Checks for updates, then applies all approved ones. If any needs Admin permission, a Windows restore point is requested first. What you chose on the Updates page about opening updated apps and putting old versions back applies here too, and going back may ask for permission again.");
            if (!confirmed)
            {
                PipelineStatusBanner = "Full pipeline cancelled before execution.";
                _setShellStatus(PipelineStatusBanner);
                return;
            }
        }

        if (!_tryAcquireBusy()) return;
        IsPipelineRunning = true;
        _cts = new CancellationTokenSource();

        PipelineLogs.Clear();
        PlannedItems.Clear();
        HasReadyPlannedItems = false;
        PlanPreviewSummaryText = "Checking updates across selected ecosystems…";
        VerificationItems.Clear();
        ViewModelHelpers.ReplaceCollection(PipelineStages, ChronologicalPipelineEngine.CreateInitialStages());
        PipelineStatusBanner = dryRun
            ? "Running Dry-Run preview (read-only)…"
            : "Running Pipeline (single Admin session + verification)…";

        try
        {
            var options = new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = dryRun,
                CreateRestorePointBeforeChanges = CreateRestorePointBeforeRun,
                Profile = SelectedProfile,
                ExcludedPackageIds = _getExclusions().ToList(),
                OnlySources = BuildSelectedSourcesFilter(),
                MaxSnapshotsRetained = Math.Clamp(_getRetention(), 5, 200)
            };

            var runResult = await _pipeline.RunAsync(
                options,
                stage => Dispatcher.UIThread.Post(() =>
                {
                    for (var i = 0; i < PipelineStages.Count; i++)
                    {
                        if (PipelineStages[i].Stage == stage.Stage)
                        {
                            PipelineStages[i] = stage;
                            break;
                        }
                    }
                }),
                log => Dispatcher.UIThread.Post(() =>
                {
                    PipelineLogs.Add(log);
                    if (PipelineLogs.Count > 500) PipelineLogs.RemoveAt(0);
                }),
                _cts.Token);

            var finalSnapshot = runResult.PostScanSnapshot ?? runResult.PreScanSnapshot;
            _onScanProduced(finalSnapshot, runResult.Diff);
            ViewModelHelpers.ReplaceCollection(PlannedItems, runResult.Plan.Items);
            HasReadyPlannedItems = runResult.Plan.ApprovedCount > 0;
            PlanPreviewSummaryText = $"{runResult.Plan.ApprovedCount} ready to update · {runResult.Plan.DeferredCount} paused · {runResult.Plan.SkippedCount} skipped";
            ViewModelHelpers.ReplaceCollection(VerificationItems, runResult.VerificationItems);
            string? cleanupNote = null;
            if (!dryRun && CleanSafeCachesAfterRun && !runResult.Cancelled && _cacheCleaner is not null)
            {
                var safeIds = finalSnapshot.Diagnostics.CacheFootprints
                    .Where(c => c.IsSafeCache && c.IsSelectedForCleanup && !string.IsNullOrWhiteSpace(c.CategoryId))
                    .Select(c => c.CategoryId)
                    .ToList();
                var (_, _, cleanMsg) = await _cacheCleaner.CleanSelectedCachesAsync(safeIds, _cts.Token);
                cleanupNote = cleanMsg;
                PipelineLogs.Add(new PipelineLogEntry
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    Stage = PipelineStageId.Verify,
                    Level = "Info",
                    Message = $"[Cleanup] {cleanMsg}"
                });
            }
            _onHistoryChanged();

            ActiveSubTab = dryRun ? "Plan" : "Verification";

            PipelineStatusBanner = runResult.Cancelled
                ? "Pipeline cancelled by user."
                : runResult.DryRun
                    ? $"Dry-Run complete: {runResult.Plan.ApprovedCount} approved, {runResult.Plan.DeferredCount} deferred, {runResult.Plan.SkippedCount} skipped."
                    : cleanupNote is not null
                        ? $"Pipeline complete: Status={runResult.OverallStatus}, {runResult.VerificationItems.Count(v => v.VersionVerified)} of {runResult.VerificationItems.Count} confirmed · {cleanupNote}"
                        : $"Pipeline complete: Status={runResult.OverallStatus}, {runResult.VerificationItems.Count(v => v.VersionVerified)} of {runResult.VerificationItems.Count} confirmed.";
            _setShellStatus(PipelineStatusBanner);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Pipeline", "The update run failed", ex);
            PipelineStatusBanner = $"Pipeline error: {ex.Message}";
            _setShellStatus(PipelineStatusBanner);
        }
        finally
        {
            _cts?.Dispose();
            _cts = null;
            IsPipelineRunning = false;
            _releaseBusy();
        }
    }

    public void Dispose()
    {
        _cts?.Dispose();
        _cts = null;
    }
}
