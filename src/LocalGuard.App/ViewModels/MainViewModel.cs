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
    private readonly Shell _shell;
    private readonly UpdatesPages _updatesPages;
    private ProcessLockHandle? _activeMaintenanceLock;
    private CancellationTokenSource? _activeScanCts;
    private DateTimeOffset? _lastScanLocalTime;
    private DateTimeOffset? _activeOpStartedUtc;
    private int _busyGate;

    [ObservableProperty] private bool _isScanning;
    private DeviceScanSnapshot? _shownSnapshot;
    private SnapshotDiff? _shownDiff;
    [ObservableProperty] private string _activeOperationText = string.Empty;
    private int _minutesSoFar;

    /// <summary>Asks the person before a change. Only the main window can.</summary>
    public Func<Question, Task<bool>>? Ask { get; set; }

    /// <summary>Restarts Windows. Says why when that did not work. A test puts its own here.</summary>
    internal Func<string?> RestartWindows { get; set; } = ShellLauncher.Restart;
    internal Func<WindowsPage, string?> StartWindowsPage { get; set; } = page => ShellLauncher.OpenWindows(page, out var error) ? null : error;

    /// <summary>A message in the corner of the window.</summary>
    public Action<ToastNotification>? ShowToast { get; set; }

    /// <summary>The windows for choosing a file. Only the main window can show them.</summary>
    public IFilePicker? Files { get; set; }

    public SecurityViewModel Security { get; }
    public NetworkViewModel Network { get; }
    public UpdatesViewModel Updates { get; }
    public ScheduleViewModel Schedule { get; }
    public PcViewModel Pc { get; }
    public AppsViewModel Apps { get; }
    public StorageViewModel Storage { get; }
    public PathViewModel PathFolders { get; }
    public AppListsViewModel AppLists { get; }
    public ActivityViewModel Activity { get; }
    public ReportsViewModel Reports { get; }
    public SettingsViewModel Settings { get; }
    public OwnUpdateViewModel OwnUpdate { get; }

    public MainViewModel(
        DeviceScanOrchestrator orchestrator,
        LocalGuardDb db,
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
        RecycleBinCleaner? recycleBin = null,
        NetworkTools? networkTools = null)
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

        var pictures = new AppPictures(new AppIconFinder().Find);
        Home = new HomePages(new HomeActions
        {
            ShowsTechnicalDetails = () => Settings!.ShowsTechnicalDetails, // made further down, and only read when a page is built
            Scan = RunQuickLocalScanAsync,
            LookOnline = RunOnlineUpdateScanAsync,
            Stop = CancelCurrentOperation,
            FixCheck = check => Security!.FixAsync(check),
            Run = ExecuteBrokerWithResultAsync,
            Update = updates => Updates!.UpdateAsync([.. updates.Select(UpdatesViewModel.KeyOf)]),
            FixAll = problems => new ProblemFixer(Updates!, Security!).FixAsync(problems, _shownSnapshot!),
            Restart = RestartPcAsync,
            OpenWindows = page => _shell!.OpenWindows(page),
            UpdateLocalGuard = () => OwnUpdate!.InstallAsync(),
            ForgetWarning = DismissStorageWarning, PictureOf = name => pictures.For(name, null)
        });
        _shell = CreateShell();
        Updates = new UpdatesViewModel(executor, _db, _shell, new UpdateHelpers
        {
            Makers = makers, GoBack = record => pipeline.RollbackRecordAsync(record),
            CleanUp = async ct => (await cacheCleaner.CleanSelectedCachesAsync([.. (_shownSnapshot?.Diagnostics.CacheFootprints ?? []).Where(c => c is { IsSafeCache: true, IsSelectedForCleanup: true, CategoryId.Length: > 0 }).Select(c => c.CategoryId)], ct)).Message
        });
        Schedule = new ScheduleViewModel(_db, notifications, _shell);
        _updatesPages = new UpdatesPages(Updates, pictures, _shell);
        var updateSettings = new UpdateSettingsPages(Updates, Schedule, pictures, _shell, [.. registry.GetSupportedAdapters().OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase).Select(a => new UpdateSource(a.Id, a.DisplayName))]);
        Apps = new AppsViewModel(registry, executor, _db, _shell, uninstaller);
        Storage = new StorageViewModel(cacheCleaner, _db, _shell, recycleBin);
        Pc = new PcViewModel(_db, _shell);
        PathFolders = new PathViewModel(pathRepair, _shell);
        Security = new SecurityViewModel(advisories, _db, _shell, ExecuteBrokerInternalAsync);
        Network = new NetworkViewModel(_db, _shell, networkTools ?? new NetworkTools(), ShowSettled);
        AppLists = new AppListsViewModel(_db, new SetupInstaller(_broker.ExecuteBatchAsync, (file, arguments, time, ct) => ProcessRunner.RunAsync(file, arguments, time, ct), ProcessRunner.PickUpNewPathFolders), _shell);
        Settings = new SettingsViewModel(_db, () => Updates.RebuildPlan());
        OwnUpdate = new OwnUpdateViewModel(_db, _appUpdateService, _shell, Settings.DataFolder) { IsWorking = () => Volatile.Read(ref _busyGate) != 0 };
        OwnUpdate.Changed += (_, _) => Home.OwnUpdate = OwnUpdate.Newer?.StatusMessage ?? string.Empty;
        Activity = new ActivityViewModel(_db);
        Reports = new ReportsViewModel(_db, logger, _shell, () => Settings.HidesPersonalDetails, CopyTextSilentAsync);
        Pages = new PageNavigator(
        [
            Home, _updatesPages, new AppsPages(Apps, Updates, _updatesPages, pictures, _shell), new StoragePages(Storage, new SpaceFinderViewModel(), _shell),
            new SecurityPages(Security, pictures, _shell, Home.ProblemsOf, updates => Updates.UpdateAsync([.. updates.Select(UpdatesViewModel.KeyOf)])), new NetworkPages(Network, pictures, _shell, Home.ProblemsOf), new PcPages(Pc, PathFolders, AppLists, pictures, _shell, Home.ProblemsOf),
            new ActivityPages(Activity, Reports, new LogViewModel(logger), _shell, Security.CheckAsAdministratorAsync, () => Home.Problems, new UpdateHistoryPages(Updates, pictures, _shell)),
            new SettingsPages(Settings, OwnUpdate, _shell, updateSettings)
        ]);
        pictures.Changed += (_, _) =>
        {
            Pages.Refresh();
            if (IsSearchOpen) FindResults(SelectedResult?.Title);
        };
        Pages.PropertyChanged += OnPageOpened;
        Home.Opened = Pages.Open;
        Home.About = Pages.About;
        Home.Changed += (_, _) => ShowCounts();
        _updatesPages.Changed += (_, _) => ShowCounts();
        Pages.OpenRoot(HomePages.Root);

        ShowWork();
        LoadPersistedState();
    }

    /// <summary>Some of Windows' own tools take many minutes, so the page says that time passes.</summary>
    public void TickOperationClock()
    {
        var minutes = IsScanning && _activeOpStartedUtc is { } started ? (int)(DateTimeOffset.UtcNow - started).TotalMinutes : 0;
        if (minutes == _minutesSoFar) return;
        _minutesSoFar = minutes;
        ShowWork();
    }

    private void CancelCurrentOperation()
    {
        var cts = _activeScanCts;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
                ActiveOperationText = "Stopping…";
            }
            catch (ObjectDisposedException)
            {
                // Quiet: the operation has already finished
            }
        }
        Apps.StopUninstalling();
        AppLists.Stop();
        Updates.Cancel();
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

    /// <param name="path">The page it is about, which a click opens.</param>
    public void NotifyToast(string message, ToastSeverity severity, string? path = null)
    {
        if (!string.IsNullOrWhiteSpace(message)) ShowToast?.Invoke(new ToastNotification(message, severity, path));
    }

    private void DismissStorageWarning() => Home.StorageWarning = string.Empty;

    private void LoadPersistedState()
    {
        Activity.ReloadHistory();
        var latest = _db.GetLatestSnapshot();
        if (latest is not null)
        {
            var history = _db.GetRecentSnapshots(2);
            SnapshotDiff? diff = history.Count == 2 ? SnapshotDiffService.Compare(history[1], history[0]) : null;
            ApplySnapshot(latest, diff);
        }

        Home.StorageWarning = _db.LastRecoveryWarning ?? string.Empty;
    }

    /// <summary>The person settled something in the shown scan, so its problem goes away everywhere and stays away after a restart.</summary>
    private void ShowSettled(DeviceScanSnapshot snapshot)
    {
        _db.SaveSnapshot(snapshot, Math.Clamp(Settings.RetentionCount, 5, 200));
        ApplySnapshot(snapshot, _shownDiff);
    }

    internal void ApplySnapshot(DeviceScanSnapshot snapshot, SnapshotDiff? diff)
    {
        _shownDiff = diff;
        _shownSnapshot = snapshot;
        _lastScan = snapshot;
        var localTime = snapshot.TimestampUtc.ToLocalTime();
        _lastScanLocalTime = localTime;
        RefreshFreshnessLabel();

        Home.Show(snapshot, UpdatePlanner.ForThisPc(snapshot, _db));
        Security.UpdateFromSnapshot(snapshot);
        Network.UpdateFromSnapshot(snapshot);
        Updates.UpdateFromSnapshot(snapshot);
        Schedule.UpdateFromSnapshot(snapshot);
        Pc.UpdateFromSnapshot(snapshot);
        Apps.UpdateFromSnapshot(snapshot);
        Storage.UpdateFromSnapshot(snapshot);
        PathFolders.Read();
        AppLists.UpdateFromSnapshot(snapshot);
        Activity.Show(snapshot, diff);
        Reports.Show(snapshot, diff);
    }

    public void Dispose()
    {
        _activeScanCts?.Cancel();
        _activeScanCts?.Dispose();
        _activeScanCts = null;
        _activeMaintenanceLock?.Dispose();
        _activeMaintenanceLock = null;
        Updates.Dispose();
        Network.Dispose();
        if (_ownsAppUpdateService)
        {
            _appUpdateService.Dispose();
        }
    }
}
