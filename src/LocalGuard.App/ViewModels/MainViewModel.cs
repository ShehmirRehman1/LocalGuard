using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input.Platform;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Lucide.Avalonia;

namespace LocalGuard.App.ViewModels;

public sealed class CommandPaletteItem
{
    public LucideIconKind Icon { get; init; } = LucideIconKind.House;
    public string Title { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string ShortcutHint { get; init; } = string.Empty;
    public Action Execute { get; init; } = static () => { };
}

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
    private readonly List<CommandPaletteItem> _allPaletteItems = [];

    [ObservableProperty] private string _selectedSection = "Overview";
    [ObservableProperty] private string _currentSectionTitle = ScreenNames.Home;
    [ObservableProperty] private string _currentSectionSubtitle = "Your PC health at a glance";
    [ObservableProperty] private double _currentSectionMaxWidth = 960;
    [ObservableProperty] private bool _isScanning;
    [ObservableProperty] private bool _includeOnlineChecks;
    private DeviceScanSnapshot? _shownSnapshot;
    [ObservableProperty] private string _storageWarningText = string.Empty;
    [ObservableProperty] private string _statusMessage = "Ready.";
    [ObservableProperty] private string _activeOperationText = string.Empty;
    [ObservableProperty] private string _activeOperationElapsedText = string.Empty;
    [ObservableProperty] private string _lastScanDisplay = "Never";
    [ObservableProperty] private string _relativeLastScanText = "Not checked yet";
    [ObservableProperty] private bool _isScanStale = true;
    [ObservableProperty] private int _pendingUpdatesCount;
    [ObservableProperty] private int _overlapsCount;
    [ObservableProperty] private int _securityAttentionCount;
    [ObservableProperty] private bool _isCommandPaletteOpen;
    [ObservableProperty] private string _commandPaletteQuery = string.Empty;
    [ObservableProperty] private CommandPaletteItem? _selectedPaletteItem;
    [ObservableProperty] private bool _isAppUpdateBannerVisible;

    public ObservableCollection<CommandPaletteItem> FilteredPaletteItems { get; } = [];

    public Func<string, string, SafetyClassification, string, Task<bool>>? ConfirmActionAsync { get; set; }
    public Func<ActionConfirmationSpec, Task<bool>>? ConfirmActionSpecAsync { get; set; }
    public Action<string, bool>? ShowToast { get; set; }
    public Action<ToastNotification>? ShowTypedToast { get; set; }

    public OverviewViewModel Overview { get; }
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
                IsAppUpdateBannerVisible = res.IsUpdateAvailable;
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

        Overview = new OverviewViewModel(
            ExecuteBrokerAndRescanAsync,
            Navigate,
            onRunQuickScan: () => _ = RunQuickLocalScanAsync(),
            onNavigateSubView: Navigate);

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

        InitializeCommandPaletteItems();
        LoadPersistedState();
    }

    private void InitializeCommandPaletteItems()
    {
        _allPaletteItems.Clear();
        _allPaletteItems.AddRange(
        [
            new CommandPaletteItem { Icon = LucideIconKind.House, Title = ScreenNames.Home, Category = "Pages", ShortcutHint = "Device health & alerts", Execute = () => Navigate("Overview") },
            new CommandPaletteItem { Icon = LucideIconKind.Download, Title = ScreenNames.Updates, Category = "Pages", ShortcutHint = "Apps, OS & update rules", Execute = () => Navigate("Updates", "Pending") },
            new CommandPaletteItem { Icon = LucideIconKind.Shield, Title = ScreenNames.Security, Category = "Pages", ShortcutHint = "Protection & startup items", Execute = () => Navigate("Security", "Posture") },
            new CommandPaletteItem { Icon = LucideIconKind.Boxes, Title = ScreenNames.Applications, Category = "Pages", ShortcutHint = "Installed apps & duplicates", Execute = () => Navigate("Applications", "Installed") },
            new CommandPaletteItem { Icon = LucideIconKind.Laptop, Title = ScreenNames.Hardware, Category = "Pages", ShortcutHint = "Storage, memory & drivers", Execute = () => Navigate("Hardware", "Storage") },
            new CommandPaletteItem { Icon = LucideIconKind.Wrench, Title = ScreenNames.Cleanup, Category = "Pages", ShortcutHint = "Caches, PATH & system repair", Execute = () => Navigate("Diagnostics", "Cache") },
            new CommandPaletteItem { Icon = LucideIconKind.RotateCcw, Title = ScreenNames.Recovery, Category = "Pages", ShortcutHint = "Restore points & schedules", Execute = () => Navigate("Recovery", "Restore") },
            new CommandPaletteItem { Icon = LucideIconKind.Clock, Title = ScreenNames.Activity, Category = "Pages", ShortcutHint = "Changes, exports & history", Execute = () => Navigate("Activity", "Diff") },
            new CommandPaletteItem { Icon = LucideIconKind.Settings, Title = ScreenNames.Settings, Category = "Pages", ShortcutHint = "Preferences & license", Execute = () => Navigate("Settings") },
            new CommandPaletteItem { Icon = LucideIconKind.RefreshCw, Title = "Quick Local Check", Category = "Actions", ShortcutHint = "Offline · F5", Execute = () => _ = RunQuickLocalScanAsync() },
            new CommandPaletteItem { Icon = LucideIconKind.Globe, Title = "Check Online Updates", Category = "Actions", ShortcutHint = "All active managers", Execute = () => _ = RunOnlineUpdateScanAsync() },
            new CommandPaletteItem { Icon = LucideIconKind.Copy, Title = ButtonNames.CopyAiBrief, Category = "Actions", ShortcutHint = "Privacy-scrubbed summary", Execute = () => _ = Activity.CopyAiBriefAsync() },
            new CommandPaletteItem { Icon = LucideIconKind.Trash, Title = "Clean Safe Caches", Category = "Actions", ShortcutHint = "Reclaim storage", Execute = () => { Navigate("Diagnostics", "Cache"); _ = Diagnostics.CleanSafeCachesAsync(); } },
            new CommandPaletteItem { Icon = LucideIconKind.ShieldCheck, Title = ButtonNames.CreateRestorePoint, Category = "Actions", ShortcutHint = "Safety checkpoint", Execute = () => _ = Overview.RunCreateRestorePointCommand.ExecuteAsync(null) },
            new CommandPaletteItem { Icon = LucideIconKind.FileText, Title = "Export HTML Report", Category = "Actions", ShortcutHint = "Save & open report", Execute = () => _ = Activity.ExportHtmlReportAsync() }
        ]);
        RefreshCommandPaletteFilter();
    }

    partial void OnSelectedSectionChanged(string value)
    {
        CurrentSectionTitle = value switch
        {
            "Overview" => ScreenNames.Home,
            "Diagnostics" => ScreenNames.Cleanup,
            _ => value
        };

        CurrentSectionSubtitle = value switch
        {
            "Overview" => "Your PC health at a glance",
            "Updates" => "Keep apps, runtimes, and Windows current safely",
            "Security" => "Protection posture, advisories, and startup items",
            "Applications" => "Installed software, duplicates, and AI tools",
            "Hardware" => "Storage drives, memory, network, and drivers",
            "Diagnostics" => "Reclaim space, clean PATH, and verify Windows files",
            "Recovery" => "Restore points, automated schedules, and setup lists",
            "Activity" => "Change history, reports, and local audit trail",
            "Settings" => "Preferences, privacy, and offline license",
            _ => string.Empty
        };

        // Single uniform content width across ALL views prevents jarring horizontal header shifts
        CurrentSectionMaxWidth = 960;
    }

    partial void OnCommandPaletteQueryChanged(string value) => RefreshCommandPaletteFilter();

    private void RefreshCommandPaletteFilter()
    {
        var q = (CommandPaletteQuery ?? string.Empty).Trim();
        var matches = _allPaletteItems.Where(i =>
            string.IsNullOrEmpty(q) ||
            i.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            i.Category.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            i.ShortcutHint.Contains(q, StringComparison.OrdinalIgnoreCase));
        ViewModelHelpers.ReplaceCollection(FilteredPaletteItems, matches);
        SelectedPaletteItem = FilteredPaletteItems.FirstOrDefault();
    }

    [RelayCommand]
    private void OpenCommandPalette()
    {
        CommandPaletteQuery = string.Empty;
        RefreshCommandPaletteFilter();
        IsCommandPaletteOpen = true;
    }

    [RelayCommand]
    private void CloseCommandPalette() => IsCommandPaletteOpen = false;

    [RelayCommand]
    private void ExecutePaletteItem(CommandPaletteItem? item)
    {
        if (item is null) return;
        IsCommandPaletteOpen = false;
        item.Execute();
    }

    [RelayCommand]
    private void Navigate(string section) => Navigate(section, null);

    public void Navigate(string section, string? subView)
    {
        if (section.Equals("Pipeline", StringComparison.OrdinalIgnoreCase))
        {
            SelectedSection = "Updates";
            Updates.SelectSubViewCommand.Execute("Pipeline");
            return;
        }

        SelectedSection = section;
        if (string.IsNullOrWhiteSpace(subView)) return;

        switch (section)
        {
            case "Updates":
                Updates.SelectSubViewCommand.Execute(subView);
                break;
            case "Security":
                Security.SelectSubViewCommand.Execute(subView);
                break;
            case "Applications":
                Applications.SelectSubViewCommand.Execute(subView);
                break;
            case "Hardware":
                Hardware.SelectSubViewCommand.Execute(subView);
                break;
            case "Diagnostics":
                Diagnostics.SelectSubViewCommand.Execute(subView);
                break;
            case "Recovery":
                Recovery.SelectSubViewCommand.Execute(subView);
                break;
            case "Activity":
                Activity.SelectSubViewCommand.Execute(subView);
                break;
        }
    }

    public void RefreshFreshnessLabel()
    {
        if (_lastScanLocalTime is not { } localTime)
        {
            RelativeLastScanText = "Not checked yet";
            IsScanStale = true;
            return;
        }

        var age = DateTimeOffset.Now - localTime;
        RelativeLastScanText = age.TotalMinutes < 2
            ? "Checked just now"
            : age.TotalHours < 1
                ? $"Checked {(int)age.TotalMinutes}m ago"
                : age.TotalDays < 1
                    ? $"Checked {(int)age.TotalHours}h ago"
                    : $"Checked {localTime:MMM d, h:mm tt}";
        IsScanStale = age.TotalHours >= 2.0;

        if (IsScanning && _activeOpStartedUtc is { } started)
        {
            var elapsed = DateTimeOffset.UtcNow - started;
            ActiveOperationElapsedText = elapsed.TotalMinutes >= 1
                ? $"{(int)elapsed.TotalMinutes}m {elapsed.Seconds:D2}s"
                : $"{(int)elapsed.TotalSeconds}s";
        }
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

    [RelayCommand]
    private void DismissStorageWarning() => StorageWarningText = string.Empty;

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

    [RelayCommand]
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

    [RelayCommand]
    private void DismissAppUpdateBanner() => IsAppUpdateBannerVisible = false;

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
        Overview.IsTechnicalMode = value;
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

        StorageWarningText = _db.LastRecoveryWarning ?? string.Empty;
    }

    private void ApplySnapshot(DeviceScanSnapshot snapshot, SnapshotDiff? diff)
    {
        _shownSnapshot = snapshot;
        _lastScan = snapshot;
        var localTime = snapshot.TimestampUtc.ToLocalTime();
        _lastScanLocalTime = localTime;
        LastScanDisplay = $"{localTime:MMM d, yyyy h:mm tt}";
        RefreshFreshnessLabel();

        PendingUpdatesCount = snapshot.Updates.PendingUpdates.Count;
        OverlapsCount = snapshot.SoftwareInventory.Overlaps.Count;
        SecurityAttentionCount = snapshot.SecurityPosture.Checks.Count(c =>
            c.Status is HealthStatus.AttentionRequired or HealthStatus.Critical);

        Overview.UpdateFromSnapshot(snapshot);
        Security.UpdateFromSnapshot(snapshot);
        Updates.UpdateFromSnapshot(snapshot);
        Hardware.UpdateFromSnapshot(snapshot);
        Applications.UpdateFromSnapshot(snapshot);
        Diagnostics.UpdateFromSnapshot(snapshot);
        Recovery.UpdateFromSnapshot(snapshot);
        Activity.UpdateFromSnapshot(snapshot, diff);
        Settings.UpdateAvailableAppChoices(snapshot.SoftwareInventory.Applications);
    }

#if DEBUG
    /// <summary>
    /// Populates the UI with a 100% fictional, in-memory snapshot for privacy-safe showcase screenshots.
    /// Never reads host hardware or writes to the local SQLite database.
    /// </summary>
    public void LoadSyntheticDemoSnapshot()
    {
        var pythonWinGet = new InstalledApplication { Name = "Python 3.13", PackageId = "Python.Python.3.13", Version = "3.13.3", Source = "WinGet", CanonicalId = "python", Publisher = "Python Software Foundation" };
        var pythonChoco = new InstalledApplication { Name = "python3", PackageId = "python3", Version = "3.13.1", Source = "Chocolatey", CanonicalId = "python", Publisher = "Python Software Foundation" };
        var nodeWinGet = new InstalledApplication { Name = "Node.js", PackageId = "OpenJS.NodeJS.LTS", Version = "22.14.0", Source = "WinGet", CanonicalId = "nodejs", Publisher = "Node.js Foundation" };
        var nodeChoco = new InstalledApplication { Name = "nodejs-lts", PackageId = "nodejs-lts", Version = "22.12.0", Source = "Chocolatey", CanonicalId = "nodejs", Publisher = "Node.js Foundation" };

        var demo = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            MachineName = "DEMO-PC",
            UserName = "user",
            OsPlatform = "Windows",
            DurationMs = 4200,
            OverallStatus = HealthStatus.AttentionRequired,
            Coverage = new ScanCoverage
            {
                Checks = [.. new[] { "os.identity", "os.uptime", "hardware.memory", "hardware.drives", "hardware.graphics", "security.firewall", "security.startup", "security.tasks", "software.ai-tools", "software.duplicates", "recovery.schedule" }
                    .Select(id => ScanCheckCatalog.Find(id)!)
                    .Select(c => new CheckRecord { Id = c.Id, Title = c.Title, Area = c.Area, Limit = c.Limit, Outcome = CheckOutcome.Ok })]
            },
            OsInfo = new OsInfo
            {
                Platform = "Windows",
                Edition = "Windows 11 Pro",
                Version = "24H2",
                Build = "26100",
                Uptime = TimeSpan.FromHours(3) + TimeSpan.FromMinutes(42),
                PendingReboot = false,
                LifecycleStatus = OsLifecycleStatus.Supported
            },
            HardwareInfo = new HardwareInfo
            {
                Manufacturer = "ExampleCorp",
                Model = "Desktop Workstation",
                Motherboard = "Standard ATX System Board",
                BiosVendor = "ExampleCorp",
                BiosVersion = "1.20",
                BiosReleaseDate = "2025-06-15",
                CpuName = "8-Core Desktop Processor",
                LogicalCores = 16,
                CpuUtilizationPercent = 14,
                TotalMemoryGb = 32.0,
                AvailableMemoryGb = 20.6,
                MemoryUtilizationPercent = 36,
                Disks =
                [
                    new DiskHealthInfo
                    {
                        Name = "NVMe System SSD 1TB",
                        MediaType = "SSD",
                        BusType = "NVMe",
                        IsPhysicalDisk = true,
                        HealthStatusText = "Healthy",
                        Status = HealthStatus.Healthy,
                        TotalSizeGb = 931.5,
                        WearPercent = 3,
                        TemperatureCelsius = 41
                    },
                    new DiskHealthInfo
                    {
                        Name = "Volume C:",
                        MediaType = "NTFS",
                        IsLogicalVolume = true,
                        HealthStatusText = "Healthy",
                        Status = HealthStatus.Healthy,
                        TotalSizeGb = 930.4,
                        FreeSpaceGb = 612.4
                    }
                ],
                ThermalReadings =
                [
                    new ThermalReading { Sensor = "NVMe System SSD 1TB", Celsius = 41.5 }
                ]
            },
            SecurityPosture = new SecurityPosture
            {
                Checks =
                [
                    new SecurityCheckResult { Id = "av", Title = "Antivirus & Real-Time Protection", Status = HealthStatus.Healthy, PlainSummary = "Microsoft Defender real-time protection is active and definitions are current." },
                    new SecurityCheckResult { Id = "pua", Title = "Defender Tamper & PUA Protection", Status = HealthStatus.AttentionRequired, PlainSummary = "PUA Protection is set to Audit-Only mode (logs unwanted apps without blocking).", SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection, RecommendedActionText = "Enable PUA Protection" },
                    new SecurityCheckResult { Id = "fw", Title = "Windows Firewall", Status = HealthStatus.Healthy, PlainSummary = "Windows Firewall is enabled across Domain, Private, and Public profiles." },
                    new SecurityCheckResult { Id = "uac", Title = "User Account Control (UAC)", Status = HealthStatus.Healthy, PlainSummary = "User Account Control is active and prompts before elevation." },
                    new SecurityCheckResult { Id = "smartscreen", Title = "Microsoft Defender SmartScreen", Status = HealthStatus.Healthy, PlainSummary = "SmartScreen protection is active for downloaded apps and files." },
                    new SecurityCheckResult { Id = "secureboot", Title = "UEFI Secure Boot", Status = HealthStatus.Healthy, PlainSummary = "Secure Boot is enabled to verify trusted boot components." },
                    new SecurityCheckResult { Id = "tpm", Title = "Trusted Platform Module (TPM)", Status = HealthStatus.Unknown, PlainSummary = "TPM driver is registered; detailed TPM state requires administrator permissions." },
                    new SecurityCheckResult { Id = "bitlocker", Title = "Drive Encryption (BitLocker)", Status = HealthStatus.Healthy, PlainSummary = "BitLocker drive encryption is active on the Windows system drive." },
                    new SecurityCheckResult { Id = "hvci", Title = "Core Isolation (Memory Integrity)", Status = HealthStatus.Healthy, PlainSummary = "Memory Integrity (HVCI) is enabled to protect core Windows processes." },
                    new SecurityCheckResult { Id = "lsa", Title = "LSA Protection (RunAsPPL)", Status = HealthStatus.Healthy, PlainSummary = "Local Security Authority Protected Process Light is enabled." },
                    new SecurityCheckResult { Id = "smbv1", Title = "Legacy File Sharing (SMBv1)", Status = HealthStatus.Healthy, PlainSummary = "SMBv1 legacy protocol is disabled." },
                    new SecurityCheckResult { Id = "rdp", Title = "Remote Desktop Exposure", Status = HealthStatus.Healthy, PlainSummary = "Remote Desktop is turned off." },
                    new SecurityCheckResult { Id = "guest", Title = "Guest Account Status", Status = HealthStatus.Healthy, PlainSummary = "Built-in Guest account is disabled." },
                    new SecurityCheckResult { Id = "updates", Title = "Automatic Security Updates", Status = HealthStatus.Healthy, PlainSummary = "Windows Update service is active and configured." }
                ],
                ClosedHoles =
                [
                    new ClosedHoleGroup
                    {
                        ProductName = "Example Browser", FromVersion = "141.0", ToVersion = "143.0", Outcome = HoleOutcome.VersionChanged,
                        FoundUtc = DateTimeOffset.UtcNow.AddDays(-9), ClosedUtc = DateTimeOffset.UtcNow.AddDays(-2),
                        CveIds = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], ExploitedCveIds = ["CVE-2026-0001"]
                    }
                ]
            },
            SoftwareInventory = new SoftwareInventory
            {
                DetectedManagers = ["WinGet", "Chocolatey", "npm", "pip"],
                Applications =
                [
                    pythonWinGet,
                    pythonChoco,
                    nodeWinGet,
                    nodeChoco,
                    new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.49.0", Source = "WinGet", CanonicalId = "git", Publisher = "The Git Development Community" },
                    new InstalledApplication { Name = "Visual Studio Code", PackageId = "Microsoft.VisualStudioCode", Version = "1.99.2", Source = "WinGet", CanonicalId = "vscode", Publisher = "Microsoft Corporation" },
                    new InstalledApplication { Name = "7-Zip", PackageId = "7zip.7zip", Version = "24.09", Source = "WinGet", CanonicalId = "7zip", Publisher = "Igor Pavlov" },
                    new InstalledApplication { Name = "PowerShell 7", PackageId = "Microsoft.PowerShell", Version = "7.5.1", Source = "WinGet", CanonicalId = "powershell", Publisher = "Microsoft Corporation" },
                    new InstalledApplication { Name = "Docker Desktop", PackageId = "Docker.DockerDesktop", Version = "4.40.0", Source = "WinGet", CanonicalId = "docker", Publisher = "Docker Inc." }
                ],
                Overlaps =
                [
                    new SoftwareOverlap
                    {
                        CanonicalId = "python",
                        DisplayName = "Python",
                        Installations = [pythonWinGet, pythonChoco],
                        Explanation = "Python is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause version mismatches or file conflicts.",
                        Recommendation = "Keep WinGet as your primary manager and pin or remove the Chocolatey copy."
                    },
                    new SoftwareOverlap
                    {
                        CanonicalId = "nodejs",
                        DisplayName = "Node.js",
                        Installations = [nodeWinGet, nodeChoco],
                        Explanation = "Node.js is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause PATH conflicts.",
                        Recommendation = "Keep WinGet as your primary manager and pin or remove the Chocolatey copy."
                    }
                ]
            },
            Diagnostics = new DiagnosticsReport
            {
                CacheFootprints =
                [
                    new CacheFootprintItem { CategoryId = "npm-cache", Category = "npm download cache", Path = "%LOCALAPPDATA%\\npm-cache", SizeMb = 185, IsSafeCache = true, IsSelectedForCleanup = true },
                    new CacheFootprintItem { CategoryId = "pip-cache", Category = "Python pip cache", Path = "%LOCALAPPDATA%\\pip\\Cache", SizeMb = 135, IsSafeCache = true, IsSelectedForCleanup = true }
                ],
                CommandShadows =
                [
                    new CommandShadow { Command = "python", WinningPath = "Python313\\python.exe", ShadowedPaths = ["Tools\\python\\python.exe"] },
                    new CommandShadow { Command = "node", WinningPath = "nodejs\\node.exe", ShadowedPaths = ["Tools\\node\\node.exe"] }
                ]
            },
            Findings =
            [
                new DiagnosticFinding
                {
                    RuleId = "software.overlap.python",
                    Severity = FindingSeverity.High,
                    Category = "Applications",
                    Title = "Multiple managers or conflicting installs for Python",
                    PlainSummary = "Python is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause version mismatches or file conflicts.",
                    Recommendation = "Choose one primary manager (for example, WinGet) and pin or remove the duplicate entry in the other manager."
                },
                new DiagnosticFinding
                {
                    RuleId = "software.overlap.nodejs",
                    Severity = FindingSeverity.High,
                    Category = "Applications",
                    Title = "Multiple managers or conflicting installs for Node.js",
                    PlainSummary = "Node.js is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause PATH conflicts.",
                    Recommendation = "Choose one primary manager (for example, WinGet) and pin or remove the duplicate entry in the other manager."
                },
                new DiagnosticFinding
                {
                    RuleId = "diagnostics.path.shadowing",
                    Severity = FindingSeverity.Medium,
                    Category = "PATH",
                    Title = "2 command(s) shadowed across multiple PATH directories",
                    PlainSummary = "Multiple copies of the same command exist in your PATH; whichever appears first wins and updates to the other may not take effect.",
                    Recommendation = "Review shadowed commands in Cleanup & Repair → PATH & Environment."
                }
            ]
        };

        ApplySnapshot(demo, null);
    }
#endif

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
