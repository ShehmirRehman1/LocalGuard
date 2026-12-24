using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Pages;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;

namespace LocalGuard.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly DeviceScanOrchestrator _orchestrator;
    private readonly LocalGuardDb _db;
    private readonly IBrokerClient _broker;
    private readonly ILocalGuardLogger _logger;
    private readonly AppUpdateService _appUpdateService;
    private readonly bool _ownsAppUpdateService;
    private readonly string _maintenanceLockName;
    private ProcessLockHandle? _activeMaintenanceLock;
    private CancellationTokenSource? _activeScanCts;
    private DateTimeOffset? _lastScanLocalTime;
    private DateTimeOffset? _activeOpStartedUtc;
    private int _busyGate;
    private bool _showingUpdateChoices;
    private bool _suppressStatusToast;

    [ObservableProperty] private bool _isScanning;
    [ObservableProperty] private bool _includeOnlineChecks;
    private DeviceScanSnapshot? _shownSnapshot;
    [ObservableProperty] private string _statusMessage = "Ready.";
    [ObservableProperty] private string _activeOperationText = string.Empty;
    [ObservableProperty] private string _activeOperationElapsedText = string.Empty;

    public Func<string, string, SafetyClassification, string, Task<bool>>? ConfirmActionAsync { get; set; }
    public Func<ActionConfirmationSpec, Task<bool>>? ConfirmActionSpecAsync { get; set; }
    public Action<string, bool>? ShowToast { get; set; }
    public Action<ToastNotification>? ShowTypedToast { get; set; }

    public PipelineViewModel Pipeline { get; }
    public SecurityViewModel Security { get; }
    public UpdatesViewModel Updates { get; }
    public HardwareViewModel Hardware { get; }
    public ApplicationsViewModel Applications { get; }
    public DiagnosticsViewModel Diagnostics { get; }
    public RecoveryViewModel Recovery { get; }
    public ActivityViewModel Activity { get; }
    public SettingsViewModel Settings { get; }

    public MainViewModel(
        DeviceScanOrchestrator orchestrator,
        LocalGuardDb db,
        OfflineLicenseService licenseService,
        LocalAdvisoryService advisories,
        SafeCacheCleaner cacheCleaner,
        PathRepairService pathRepair,
        LocalNotificationService notifications,
        MaintenanceExecutionService executor,
        PackageAdapterRegistry registry,
        ChronologicalPipelineEngine pipeline,
        IBrokerClient broker,
        ILocalGuardLogger logger,
        string? maintenanceLockName = null,
        AppUpdateService? appUpdateService = null,
        UninstallService? uninstaller = null,
        MakerUpdateService? makers = null,
        RecycleBinCleaner? recycleBin = null)
    {
        _orchestrator = orchestrator;
        _db = db;
        _broker = broker;
        _logger = logger;
        _attackAlerts = new AttackAlertSender(db, async (title, body) => (await notifications.SendNotificationAsync(title, body)).Succeeded);
        _ownsAppUpdateService = appUpdateService is null;
        _appUpdateService = appUpdateService ?? new AppUpdateService(logger);
        _maintenanceLockName = string.IsNullOrWhiteSpace(maintenanceLockName)
            ? LocalGuardProcessLocks.MaintenanceExecutionLockName
            : maintenanceLockName;

        Home = new HomePages(new HomeActions
        {
            Scan = RunQuickLocalScanAsync,
            LookOnline = RunOnlineUpdateScanAsync,
            Stop = CancelCurrentOperation,
            FixCheck = check => Security!.RunSecurityActionCommand.ExecuteAsync(check),
            Run = ExecuteBrokerAndRescanAsync,
            UpdateLocalGuard = () => Settings!.DownloadAndInstallAppUpdateCommand.ExecuteAsync(null),
            ForgetWarning = DismissStorageWarning
        });
        Pages = new PageNavigator([Home]) { Elsewhere = OpenOldScreen };
        Pages.PropertyChanged += OnPageOpened;
        Home.Opened = Pages.Open;
        Home.Changed += (_, _) => ShowCounts();
        Pages.OpenRoot(HomePages.Root);

        Activity = new ActivityViewModel(
            _db,
            logger,
            msg => SetStatusQuietOrToast(msg),
            () => Settings?.AnonymizeAiExports ?? true,
            CopyTextSilentAsync,
            (msg, sev) => NotifyToast(msg, sev));

        Updates = new UpdatesViewModel(
            executor,
            _db,
            ExecuteBrokerAndRescanAsync,
            ConfirmActionOrDefaultAsync,
            () => Settings?.ExcludedPackageIds.ToList() ?? [],
            id => Settings?.AddExclusionById(id),
            TryAcquireBusy,
            ReleaseBusy,
            RefreshScanAsync,
            msg => SetStatusWithAutoToast(msg),
            ShowUpdateChoices,
            onOnlineCheckRequested: () => _ = RunOnlineUpdateScanAsync(),
            onPinnedChanged: () => Applications?.ReloadPinnedPackages(),
            onNotify: (msg, sev) => NotifyToast(msg, sev),
            onConfirmSpec: ConfirmActionSpecOrDefaultAsync,
            onNavigate: Navigate,
            makers: makers);

        Settings = new SettingsViewModel(
            _db,
            licenseService,
            advisories,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit(),
            () => Updates.RebuildPlan(),
            ShowUpdateChoices,
            onNavigate: Navigate,
            onTechnicalModeChanged: SaveTechnicalMode,
            appUpdateService: _appUpdateService,
            onConfirmSpec: ConfirmActionSpecOrDefaultAsync,
            onNotify: (msg, sev) => NotifyToast(msg, sev),
            onAppUpdateAvailable: res =>
            {
                Home.OwnUpdate = res.IsUpdateAvailable ? res.StatusMessage : string.Empty;
            });

        Settings.IsWorking = () => Volatile.Read(ref _busyGate) != 0;
        Settings.TryBegin = TryAcquireBusy;
        Settings.End = ReleaseBusy;
        Updates.ReloadRules();

        Diagnostics = new DiagnosticsViewModel(
            cacheCleaner,
            pathRepair,
            _db,
            ExecuteBrokerAndRescanAsync,
            ConfirmActionOrDefaultAsync,
            TryAcquireBusy,
            ReleaseBusy,
            RefreshScanAsync,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit(),
            executeBrokerBatch: (request, onProgress) => ExecuteBrokerBatchCoreAsync(request, onProgress, CancellationToken.None),
            executeBrokerWithResult: ExecuteBrokerWithResultAsync,
            onConfirmSpec: ConfirmActionSpecOrDefaultAsync,
            onNotify: (msg, sev) => NotifyToast(msg, sev),
            recycleBin: recycleBin);

        Pipeline = new PipelineViewModel(
            pipeline,
            registry,
            _db.GetUpdateChoices,
            () => IncludeOnlineChecks,
            () => Settings.RetentionCount,
            () => Settings.ExcludedPackageIds.ToList(),
            ConfirmActionOrDefaultAsync,
            TryAcquireBusy,
            ReleaseBusy,
            ApplySnapshot,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit(),
            cacheCleaner: cacheCleaner);

        Security = new SecurityViewModel(
            advisories,
            _db,
            ExecuteBrokerWithVersionAndRescanAsync,
            TryAcquireBusy,
            ReleaseBusy,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit());

        Hardware = new HardwareViewModel(
            _db,
            ExecuteBrokerAndRescanAsync,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit());

        Applications = new ApplicationsViewModel(
            registry,
            ExecuteBrokerAndRescanAsync,
            executor,
            _db,
            ConfirmActionOrDefaultAsync,
            TryAcquireBusy,
            ReleaseBusy,
            RefreshScanAsync,
            msg => SetStatusWithAutoToast(msg),
            () => Updates.RebuildPlan(),
            onCopyText: CopyTextAsync,
            onConfirmSpec: ConfirmActionSpecOrDefaultAsync,
            onNotify: (msg, sev) => NotifyToast(msg, sev),
            uninstaller: uninstaller,
            onHistoryChanged: () => Activity.ReloadHistoryAndAudit());

        Recovery = new RecoveryViewModel(
            _db,
            pipeline,
            notifications,
            ExecuteBrokerAndRescanAsync,
            new SetupInstaller(ExecuteBrokerBatchCoreAsync, RunInstallerAsync, ProcessRunner.PickUpNewPathFolders),
            ConfirmActionSpecOrDefaultAsync,
            ConfirmActionOrDefaultAsync,
            TryAcquireBusy,
            ReleaseBusy,
            RefreshScanAsync,
            msg => SetStatusWithAutoToast(msg),
            () => Activity.ReloadHistoryAndAudit(),
            registry: registry);

        ShowWork();
        LoadPersistedState();
    }

    public void TickOperationClock()
    {
        if (!IsScanning || _activeOpStartedUtc is not { } started) return;
        var elapsed = DateTimeOffset.UtcNow - started;
        ActiveOperationElapsedText = elapsed.TotalMinutes >= 1
            ? $"{(int)elapsed.TotalMinutes}m {elapsed.Seconds:D2}s"
            : $"{(int)elapsed.TotalSeconds}s";
    }

    [RelayCommand]
    private void CancelCurrentOperation()
    {
        var cts = _activeScanCts;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
                ActiveOperationText = "Canceling…";
            }
            catch (ObjectDisposedException)
            {
                // Quiet: the operation has already finished
            }
        }
        Applications.StopUninstalling();
        if (Updates.IsBatchExecuting)
        {
            Updates.CancelBatchCommand.Execute(null);
        }
        if (Pipeline.IsPipelineRunning)
        {
            Pipeline.CancelPipelineCommand.Execute(null);
        }
    }

    [RelayCommand]
    private async Task CopyTextAsync(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        var ok = await CopyTextSilentAsync(text);
        NotifyToast(ok ? "Copied to clipboard." : "Could not access the clipboard.", ok ? ToastSeverity.Success : ToastSeverity.Error);
    }

    private static async Task<bool> CopyTextSilentAsync(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        try
        {
            if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop &&
                desktop.MainWindow?.Clipboard is { } clipboard)
            {
                await clipboard.SetTextAsync(text);
                return true;
            }
            return false;
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Clipboard", "The text could not be copied", ex);
            return false;
        }
    }

    public void NotifyToast(string message, ToastSeverity severity, string? title = null)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        if (ShowTypedToast is not null)
        {
            ShowTypedToast(new ToastNotification(message, severity, title));
        }
        else
        {
            ShowToast?.Invoke(message, severity is ToastSeverity.Warning or ToastSeverity.Error);
        }
    }

    private void SetStatusQuietOrToast(string value)
    {
        _suppressStatusToast = true;
        try
        {
            StatusMessage = value;
        }
        finally
        {
            _suppressStatusToast = false;
        }
    }

    internal void SetStatusWithAutoToast(string value)
    {
        if (IsScanning) ActiveOperationText = value;
        StatusMessage = value;
    }

    partial void OnStatusMessageChanged(string value)
    {
        if (_suppressStatusToast || string.IsNullOrWhiteSpace(value) || value.EndsWith("...", StringComparison.Ordinal) || value.EndsWith("…", StringComparison.Ordinal))
            return;

        var severity = BrokerErrorTranslator.ClassifyStatusMessage(value);
        NotifyToast(value, severity);
    }

    internal bool TryAcquireBusy()
    {
        const string IsBusy = "Another LocalGuard task is currently running. Please wait a moment.";
        if (Interlocked.CompareExchange(ref _busyGate, 1, 0) != 0)
        {
            NotifyToast(IsBusy, ToastSeverity.Info);
            return false;
        }

        var procLock = LocalGuardProcessLocks.TryAcquire(_maintenanceLockName, TimeSpan.Zero);
        if (procLock is null)
        {
            Interlocked.Exchange(ref _busyGate, 0);
            NotifyToast(IsBusy, ToastSeverity.Info);
            return false;
        }
        _activeMaintenanceLock = procLock;
        _activeOpStartedUtc = DateTimeOffset.UtcNow;
        ActiveOperationElapsedText = "0s";
        ActiveOperationText = "Working…";
        IsScanning = true;
        return true;
    }

    internal void ReleaseBusy()
    {
        Interlocked.Exchange(ref _activeMaintenanceLock, null)?.Dispose();
        Interlocked.Exchange(ref _busyGate, 0);
        _activeOpStartedUtc = null;
        ActiveOperationElapsedText = string.Empty;
        ActiveOperationText = string.Empty;
        IsScanning = false;
    }

    /// <summary>After a change, the scan looks for the same things as the one on the screen. Without the internet, every update that is still waiting would vanish from the list.</summary>
    internal static bool LooksOnlineAgain(bool always, DeviceScanSnapshot? shown) => always || shown?.Updates.OnlineChecksPerformed == true;

    private Task RefreshScanAsync() => RunScanCoreAsync(LooksOnlineAgain(IncludeOnlineChecks, _shownSnapshot));

    private async Task RunScanCoreAsync(bool includeOnline, CancellationToken cancellationToken = default)
    {
        ActiveOperationText = includeOnline
            ? "Checking system health & online updates…"
            : "Checking system health locally…";
        SetStatusQuietOrToast(includeOnline
            ? "Scanning hardware, security, AI workspace, and checking online updates..."
            : "Running comprehensive local device scan (offline)...");

        try
        {
            if (includeOnline) RememberOnlineCheck();
            var (snapshot, diff) = await _orchestrator.RunScanAsync(
                includeOnline,
                Math.Clamp(Settings.RetentionCount, 5, 200),
                msg => Dispatcher.UIThread.Post(() => ActiveOperationText = msg),
                cancellationToken);

            ApplySnapshot(snapshot, diff);
            Activity.ReloadHistoryAndAudit();

            var durationText = snapshot.DurationMs >= 1000
                ? $"{snapshot.DurationMs / 1000.0:F1}s"
                : "<1s";
            var summary = snapshot.OverallStatus switch
            {
                HealthStatus.Healthy when !snapshot.Coverage.IsComplete => $"No problem found in what was checked · {snapshot.Coverage.Headline}",
                HealthStatus.Healthy => $"All clear · Checked in {durationText} ({snapshot.SoftwareInventory.Applications.Count} apps)",
                HealthStatus.AttentionRequired => $"Check finished in {durationText} · {snapshot.Findings.Count} item(s) need attention",
                HealthStatus.Critical => $"Check finished in {durationText} · Critical issue detected ({snapshot.Findings.Count} finding(s))",
                _ => $"Check finished in {durationText} · {snapshot.SoftwareInventory.Applications.Count} apps scanned"
            };
            var closed = snapshot.SecurityPosture.ClosedHoles.Where(h => h.ClosedUtc == snapshot.TimestampUtc && h.Outcome != HoleOutcome.ListCorrected).ToList();
            if (closed.Count > 0) summary = $"{summary} · {closed.Sum(h => h.CveIds.Count)} security hole(s) closed in {string.Join(", ", closed.Select(h => h.ProductName))}";
            SetStatusQuietOrToast(summary);
            NotifyToast(summary, BrokerErrorTranslator.ClassifyStatusMessage(snapshot.OverallStatus == HealthStatus.Healthy ? "complete" : snapshot.OverallStatus.ToString()));
            if (_logger.LostLines > 0) NotifyToast($"The log is incomplete. {_logger.LostLines} line(s) could not be written: {_logger.LastProblem}", ToastSeverity.Warning);
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("App", "The person stopped the scan");
            SetStatusQuietOrToast("Device check canceled.");
            NotifyToast("Device check canceled.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            _logger.Error("Scan", "Device scan failed", ex);
            SetStatusQuietOrToast($"Scan error: {ex.Message}");
            NotifyToast("Could not complete the device check. Try again in a moment.", ToastSeverity.Error);
        }
    }

    private void DismissStorageWarning() => Home.StorageWarning = string.Empty;

    [RelayCommand]
    private async Task RunQuickLocalScanAsync()
    {
        IncludeOnlineChecks = false;
        if (!TryAcquireBusy()) return;
        _activeScanCts = new CancellationTokenSource();
        try
        {
            await RunScanCoreAsync(includeOnline: false, _activeScanCts.Token);
        }
        finally
        {
            _activeScanCts.Dispose();
            _activeScanCts = null;
            ReleaseBusy();
        }
    }

    private async Task RunOnlineUpdateScanAsync()
    {
        IncludeOnlineChecks = true;
        if (!TryAcquireBusy()) return;
        _activeScanCts = new CancellationTokenSource();
        var completed = false;
        try
        {
            await RunScanCoreAsync(includeOnline: true, _activeScanCts.Token);
            completed = !_activeScanCts.IsCancellationRequested;
        }
        finally
        {
            _activeScanCts.Dispose();
            _activeScanCts = null;
            ReleaseBusy();
        }

        if (completed && Settings.CheckAppUpdatesOnOnlineScan)
        {
            await Settings.CheckForAppUpdatesAsync(silentIfUpToDate: true);
        }
    }

    public async Task RunOnlineScanOnceAsync()
    {
        if (!TryAcquireBusy()) return;
        _activeScanCts = new CancellationTokenSource();
        var completed = false;
        try
        {
            await RunScanCoreAsync(includeOnline: true, _activeScanCts.Token);
            completed = !_activeScanCts.IsCancellationRequested;
        }
        finally
        {
            _activeScanCts.Dispose();
            _activeScanCts = null;
            ReleaseBusy();
        }

        if (completed && Settings.CheckAppUpdatesOnOnlineScan)
        {
            await Settings.CheckForAppUpdatesAsync(silentIfUpToDate: true);
        }
    }

    /// <summary>LocalGuard was opened again by its own installer.</summary>
    public void ReportOwnUpdate()
    {
        AppUpdateService.RemoveInstallers(Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "Updates"));
        var text = $"LocalGuard was updated to version {AppVersionInfo.CurrentVersion}.";
        _db.AppendAudit(new AuditRecord { Source = "AppUpdates", Action = "OwnUpdateFinished", Target = AppVersionInfo.CurrentVersion, Reason = "Opened again by its own installer", Result = "Succeeded", VerificationStatus = "Verified", Details = text });
        NotifyToast(text, ToastSeverity.Success);
    }

    private Task<bool> ExecuteBrokerAndRescanAsync(BrokerActionId action, string? targetId, string reason) =>
        ExecuteBrokerWithVersionAndRescanAsync(action, targetId, targetVersion: null, reason);

    private void SaveTechnicalMode(bool value)
    {
        _db.SetSetting("ui.technical_mode", value ? "true" : "false");
        PropagateTechnicalMode(value);
    }

    private void PropagateTechnicalMode(bool value)
    {
        Security.IsTechnicalMode = value;
    }

    internal Task<bool> ConfirmActionOrDefaultAsync(string title, string target, SafetyClassification safety, string reason)
    {
        if (ConfirmActionSpecAsync is not null)
        {
            return ConfirmActionSpecAsync(ActionConfirmationSpec.FromBasic(title, target, safety, reason));
        }
        if (ConfirmActionAsync is not null)
        {
            return ConfirmActionAsync(title, target, safety, reason);
        }

        SetStatusQuietOrToast($"Confirmation dialog unavailable; cancelled '{title}'.");
        NotifyToast("Confirmation dialog unavailable; action canceled for safety.", ToastSeverity.Warning);
        return Task.FromResult(false);
    }

    internal Task<bool> ConfirmActionSpecOrDefaultAsync(ActionConfirmationSpec spec)
    {
        if (ConfirmActionSpecAsync is not null)
        {
            return ConfirmActionSpecAsync(spec);
        }
        if (ConfirmActionAsync is not null)
        {
            return ConfirmActionAsync(spec.Title, spec.Target, spec.Safety, spec.WhatChanges);
        }

        SetStatusQuietOrToast($"Confirmation dialog unavailable; cancelled '{spec.Title}'.");
        NotifyToast("Confirmation dialog unavailable; action canceled for safety.", ToastSeverity.Warning);
        return Task.FromResult(false);
    }

    private void ShowUpdateChoices(UpdateChoices choices)
    {
        if (_showingUpdateChoices) return;
        _showingUpdateChoices = true;
        try
        {
            Settings.SelectedUpdateScope = choices.Scope;
            Updates.SelectedScope = choices.Scope;
            Updates.RebuildPlan();
        }
        finally
        {
            _showingUpdateChoices = false;
        }
    }

    private Task<bool> ExecuteBrokerWithVersionAndRescanAsync(BrokerActionId action, string? targetId, string? targetVersion, string reason) =>
        ExecuteBrokerInternalAsync(action, targetId, targetVersion, reason).ContinueWith(t => t.Result.Succeeded, TaskScheduler.Default);

    internal Task<BrokerResult> ExecuteBrokerWithResultAsync(BrokerActionId action, string? targetId, string reason) =>
        ExecuteBrokerInternalAsync(action, targetId, targetVersion: null, reason);

    private async Task<BrokerResult> ExecuteBrokerInternalAsync(BrokerActionId action, string? targetId, string? targetVersion, string reason)
    {
        if (Volatile.Read(ref _busyGate) != 0)
        {
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = "Another operation is currently running." };
        }

        var spec = ActionConfirmationSpec.FromBrokerAction(action, targetId, reason);
        // Every one of these makes Windows ask for permission, so each is explained first
        if (!await ConfirmActionSpecOrDefaultAsync(spec))
        {
            SetStatusQuietOrToast($"Cancelled {action} before execution.");
            NotifyToast($"{spec.Title} canceled.", ToastSeverity.Info);
            return new BrokerResult { Succeeded = false, ExitCode = 1223, Summary = "Canceled by user." };
        }

        if (!TryAcquireBusy())
        {
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = "Another operation is currently running." };
        }

        ActiveOperationText = $"{spec.Title}…";
        SetStatusQuietOrToast($"Requesting elevated broker for {action}...");
        try
        {
            var result = await _broker.ExecuteAsync(new BrokerRequest
            {
                Action = action,
                TargetId = targetId,
                TargetVersion = targetVersion,
                Reason = reason
            }, CancellationToken.None);

            if (result.Succeeded)
            {
                if (action == BrokerActionId.CollectPrivilegedHardwareProbe)
                {
                    var probeJson = PrivilegedProbeApplier.ExtractJsonPayload(result.RedactedOutput);
                    if (!string.IsNullOrWhiteSpace(probeJson))
                    {
                        _db.SavePrivilegedHardwareProbe(probeJson);
                    }
                }
                SetStatusQuietOrToast($"{spec.Title} finished. Refreshing device state...");
                await RefreshScanAsync();
                NotifyToast($"{spec.Title} completed.", ToastSeverity.Success);
            }
            else
            {
                var friendly = BrokerErrorTranslator.ToUserMessage(action, result.Summary);
                SetStatusQuietOrToast($"Action did not complete: {friendly}");
                NotifyToast(friendly, friendly.Contains("canceled", StringComparison.OrdinalIgnoreCase) ? ToastSeverity.Info : ToastSeverity.Error);
            }

            Activity.ReloadHistoryAndAudit();
            return result;
        }
        catch (Exception ex)
        {
            _logger.Error("Broker", $"Broker action {action} failed", ex);
            var friendly = BrokerErrorTranslator.ToUserMessage(action, ex.Message);
            SetStatusQuietOrToast($"Broker action failed: {friendly}");
            NotifyToast(friendly, ToastSeverity.Error);
            return new BrokerResult { Succeeded = false, ExitCode = -1, Summary = friendly };
        }
        finally
        {
            ReleaseBusy();
        }
    }

    private async Task<ProcessRunResult> RunInstallerAsync(string file, IReadOnlyList<string> arguments, int timeoutMs, CancellationToken ct)
    {
        if (!TryAcquireBusy()) return new ProcessRunResult(false, -1, string.Empty, "Another operation is currently running.", false);
        try
        {
            return await ProcessRunner.RunAsync(file, arguments, timeoutMs, ct);
        }
        finally
        {
            ReleaseBusy();
        }
    }

    private async Task<BrokerBatchResult> ExecuteBrokerBatchCoreAsync(BrokerBatchRequest batchRequest, Action<BrokerStreamEvent>? onProgress, CancellationToken ct)
    {
        if (!TryAcquireBusy())
        {
            return new BrokerBatchResult { Succeeded = false, FailedCount = batchRequest.Steps.Count, FailureReason = "Another operation is running." };
        }

        ActiveOperationText = $"Running {batchRequest.Steps.Count} step(s) as administrator…";
        try
        {
            var result = await _broker.ExecuteBatchAsync(batchRequest, onProgress, ct);
            Activity.ReloadHistoryAndAudit();
            return result;
        }
        finally
        {
            ReleaseBusy();
        }
    }

    private void LoadPersistedState()
    {
        var techPref = _db.GetSetting("ui.technical_mode");
        var techMode = string.Equals(techPref, "true", StringComparison.OrdinalIgnoreCase);
        Settings.ExpandTechnicalByDefault = techMode;
        PropagateTechnicalMode(techMode);

        Activity.ReloadHistoryAndAudit();
        var latest = _db.GetLatestSnapshot();
        if (latest is not null)
        {
            var history = _db.GetRecentSnapshots(2);
            SnapshotDiff? diff = history.Count == 2 ? SnapshotDiffService.Compare(history[1], history[0]) : null;
            ApplySnapshot(latest, diff);
        }

        Home.StorageWarning = _db.LastRecoveryWarning ?? string.Empty;
    }

    private void ApplySnapshot(DeviceScanSnapshot snapshot, SnapshotDiff? diff)
    {
        _shownSnapshot = snapshot;
        _lastScan = snapshot;
        var localTime = snapshot.TimestampUtc.ToLocalTime();
        _lastScanLocalTime = localTime;
        RefreshFreshnessLabel();

        Home.Show(snapshot, UpdatePlanner.ForThisPc(snapshot, _db));
        Security.UpdateFromSnapshot(snapshot);
        Updates.UpdateFromSnapshot(snapshot);
        Hardware.UpdateFromSnapshot(snapshot);
        Applications.UpdateFromSnapshot(snapshot);
        Diagnostics.UpdateFromSnapshot(snapshot);
        Recovery.UpdateFromSnapshot(snapshot);
        Activity.UpdateFromSnapshot(snapshot, diff);
        Settings.UpdateAvailableAppChoices(snapshot.SoftwareInventory.Applications);
    }

    public void Dispose()
    {
        _activeScanCts?.Cancel();
        _activeScanCts?.Dispose();
        _activeScanCts = null;
        _activeMaintenanceLock?.Dispose();
        _activeMaintenanceLock = null;
        Updates.Dispose();
        Settings.Dispose();
        if (_ownsAppUpdateService)
        {
            _appUpdateService.Dispose();
        }
    }
}
