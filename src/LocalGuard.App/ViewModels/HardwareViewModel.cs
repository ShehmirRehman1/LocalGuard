using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public sealed partial class HardwareViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string, Task<bool>> _runBroker;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private ScanCoverage _coverage = new();
    [ObservableProperty] private string _batterySummaryText = "Not scanned yet.";
    [ObservableProperty] private string _batteryCapacityText = string.Empty;
    [ObservableProperty] private string _driverSearchQuery = string.Empty;
    [ObservableProperty] private bool _hasDriverSearchQuery;
    [ObservableProperty] private string _driversCountDisplay = "0 drivers";
    [ObservableProperty] private string _driversEmptyMessage = "Not scanned yet. Run a local scan from the sidebar to list device drivers.";
    [ObservableProperty] private string _activeSubView = "Storage";
    [ObservableProperty] private string _windowsTitle = "Windows";
    [ObservableProperty] private string _windowsSubtitle = "Run a scan to see its version and how long it gets security updates";
    [ObservableProperty] private HealthStatus _windowsStatus = HealthStatus.Unknown;
    [ObservableProperty] private string _cpuSpecTitle = "Processor";
    [ObservableProperty] private string _cpuSpecSubtitle = "Run a scan to inspect CPU details";
    [ObservableProperty] private string _cpuUtilizationBadge = "—";
    [ObservableProperty] private string _memorySpecTitle = "Memory";
    [ObservableProperty] private string _memorySpecSubtitle = "Run a scan to inspect RAM details";
    [ObservableProperty] private string _memoryUtilizationBadge = "—";
    [ObservableProperty] private string _boardSpecTitle = "Motherboard & BIOS";
    [ObservableProperty] private string _boardSpecSubtitle = "Run a scan to inspect firmware";
    [ObservableProperty] private string _probeStatusCaption = "Standard mode";

    public ObservableCollection<RamModuleInfo> RamModules { get; } = [];
    public ObservableCollection<GpuInfo> Gpus { get; } = [];
    public ObservableCollection<NetworkAdapterInfo> NetworkAdapters { get; } = [];
    public ObservableCollection<DiskHealthInfo> Disks { get; } = [];
    public ObservableCollection<DriveHealthTrend> DriveTrends { get; } = [];
    public ObservableCollection<ThermalReading> ThermalReadings { get; } = [];
    public ObservableCollection<ReliabilityEvent> RecentCrashes { get; } = [];
    public ObservableCollection<ReliabilityEvent> UnexpectedShutdowns { get; } = [];
    public ObservableCollection<DriverInfo> FilteredDrivers { get; } = [];
    public ObservableCollection<DriverBackupRecord> DriverBackups { get; } = [];

    public HardwareViewModel(
        LocalGuardDb db,
        Func<BrokerActionId, string?, string, Task<bool>> runBroker,
        Action<string> setShellStatus,
        Action onHistoryChanged)
    {
        _db = db;
        _runBroker = runBroker;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
        ReloadDriverBackups();
    }

    partial void OnDriverSearchQueryChanged(string value)
    {
        HasDriverSearchQuery = !string.IsNullOrWhiteSpace(value);
        RefreshFilteredDrivers();
    }

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    [RelayCommand]
    private void ClearDriverSearch() => DriverSearchQuery = string.Empty;

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        Coverage = snapshot.Coverage;
        _snapshot = snapshot;

        var os = snapshot.OsInfo;
        WindowsTitle = $"{os.Edition} {os.Version}".Trim();
        WindowsSubtitle = $"Build {os.Build} · {os.Architecture} · {os.LifecycleNote}";
        WindowsStatus = os.LifecycleStatus switch
        {
            OsLifecycleStatus.Supported => HealthStatus.Healthy,
            OsLifecycleStatus.ApproachingEol => HealthStatus.AttentionRequired,
            OsLifecycleStatus.EndOfLife => HealthStatus.Critical,
            _ => HealthStatus.Unknown
        };

        var cpuStr = snapshot.HardwareInfo.CpuUtilizationPercent.HasValue
            ? $"{snapshot.HardwareInfo.CpuUtilizationPercent:F0}% load"
            : "—";
        CpuSpecTitle = string.IsNullOrWhiteSpace(snapshot.HardwareInfo.CpuName)
            ? "Processor"
            : snapshot.HardwareInfo.CpuName;
        CpuSpecSubtitle = snapshot.HardwareInfo.LogicalCores > 0
            ? $"{snapshot.HardwareInfo.LogicalCores} logical threads · Sampled at last check"
            : "Sampled at last check";
        CpuUtilizationBadge = cpuStr;

        var totalGb = snapshot.HardwareInfo.TotalMemoryGb;
        var freeGb = snapshot.HardwareInfo.AvailableMemoryGb;
        MemorySpecTitle = totalGb > 0 ? $"{totalGb:F1} GB Memory" : "Memory";
        MemorySpecSubtitle = totalGb is { } total && freeGb is { } free
            ? $"{Math.Max(0, total - free):F1} GB used · {free:F1} GB available"
            : "The amount in use could not be read";
        MemoryUtilizationBadge = snapshot.HardwareInfo.MemoryUtilizationPercent.HasValue
            ? $"{snapshot.HardwareInfo.MemoryUtilizationPercent:F0}% used"
            : "—";

        var board = string.IsNullOrWhiteSpace(snapshot.HardwareInfo.Motherboard)
            ? snapshot.HardwareInfo.Manufacturer
            : snapshot.HardwareInfo.Motherboard;
        BoardSpecTitle = string.IsNullOrWhiteSpace(board) ? "Motherboard & BIOS" : board;
        var pc = $"{snapshot.HardwareInfo.Manufacturer} {snapshot.HardwareInfo.Model}".Trim();
        BoardSpecSubtitle = (pc.Length > 0 ? $"PC model {pc} · " : string.Empty) + (string.IsNullOrWhiteSpace(snapshot.HardwareInfo.BiosVersion)
            ? "BIOS version could not be read"
            : $"BIOS {snapshot.HardwareInfo.BiosVendor} {snapshot.HardwareInfo.BiosVersion} ({snapshot.HardwareInfo.BiosReleaseDate})");

        ProbeStatusCaption = snapshot.HardwareInfo.PrivilegedProbeTimestampUtc.HasValue
            ? $"Firmware checked {snapshot.HardwareInfo.PrivilegedProbeTimestampUtc.Value.ToLocalTime():MMM d, h:mm tt}"
            : "Standard mode · Click Probe Firmware & SMART for full counters";

        if (snapshot.HardwareInfo.Battery is { IsPresent: true } bat)
        {
            var pct = bat.ChargePercent.HasValue ? $"{bat.ChargePercent}%" : "N/A";
            var wear = bat.WearPercent.HasValue ? $"{bat.WearPercent:F1}% wear" : "Wear N/A";
            BatterySummaryText = $"{bat.Status} · {pct} charged · {wear}";
            BatteryCapacityText = bat.DesignCapacityMwh.HasValue && bat.FullChargeCapacityMwh.HasValue
                ? $"Full Charge: {bat.FullChargeCapacityMwh:N0} mWh / Design: {bat.DesignCapacityMwh:N0} mWh"
                : "Its original and present capacity could not be read";
        }
        else
        {
            BatterySummaryText = snapshot.Coverage.WhyUnknown("HardwareInfo.Battery") is { } why ? $"Could not be checked. {why}" : "No battery detected (desktop or AC-powered).";
            BatteryCapacityText = string.Empty;
        }

        // Sort Connected (Up) network adapters first!
        var orderedAdapters = snapshot.HardwareInfo.NetworkAdapters
            .OrderByDescending(a => string.Equals(a.Status, "Up", StringComparison.OrdinalIgnoreCase))
            .ThenByDescending(a => a.SpeedMbps)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        ViewModelHelpers.ReplaceCollection(RamModules, snapshot.HardwareInfo.RamModules);
        ViewModelHelpers.ReplaceCollection(Gpus, snapshot.HardwareInfo.Gpus);
        ViewModelHelpers.ReplaceCollection(NetworkAdapters, orderedAdapters);
        ViewModelHelpers.ReplaceCollection(Disks, snapshot.HardwareInfo.Disks);
        ViewModelHelpers.ReplaceCollection(DriveTrends, snapshot.HardwareInfo.DriveTrends);
        ViewModelHelpers.ReplaceCollection(ThermalReadings, snapshot.HardwareInfo.ThermalReadings);
        ViewModelHelpers.ReplaceCollection(RecentCrashes, snapshot.HardwareInfo.RecentCrashes);
        ViewModelHelpers.ReplaceCollection(UnexpectedShutdowns, snapshot.HardwareInfo.UnexpectedShutdownEvents);
        RefreshFilteredDrivers();
        ReloadDriverBackups();
    }

    public void ReloadDriverBackups() =>
        ViewModelHelpers.ReplaceCollection(DriverBackups, _db.GetDriverBackups(20));

    [RelayCommand]
    private async Task RunPrivilegedProbeAsync()
    {
        try
        {
            await _runBroker(BrokerActionId.CollectPrivilegedHardwareProbe, null, "Collect elevated NVMe SMART, TPM specs, and Exploit Protection telemetry");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Hardware", "The administrator check failed", ex);
            _setShellStatus($"Privileged probe failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task BackupDriversAsync()
    {
        try
        {
            var slug = $"drivers-{DateTime.UtcNow:yyyyMMdd-HHmmss}";
            var ok = await _runBroker(BrokerActionId.ExportDriversBackup, slug, "Export installed Windows device drivers via DISM");
            if (!ok) return;

            var destDir = Path.Combine(GetDriverBackupsRoot(), slug);
            if (!Directory.Exists(destDir))
            {
                _setShellStatus("Driver backup finished, but the output folder was not found.");
                return;
            }

            int? infCount = null;
            try
            {
                infCount = Directory.EnumerateFiles(destDir, "*.inf", SearchOption.AllDirectories).Count();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                RunContext.Log.Warn("Drivers", "The drivers in the new backup folder could not be counted", ex);
            }

            _db.SaveDriverBackupRecord(new DriverBackupRecord
            {
                Id = slug,
                CreatedUtc = DateTimeOffset.UtcNow,
                BackupPath = destDir,
                DriverCount = infCount ?? 0,
                Notes = infCount switch
                {
                    null => "The backup was made, but its files could not be counted.",
                    0 => "The backup folder has no drivers in it.",
                    _ => $"Exported {infCount} driver packages."
                }
            });
            ReloadDriverBackups();
            _onHistoryChanged();
            _setShellStatus(infCount is null ? "Driver backup saved. Its files could not be counted." : $"Driver backup saved ({infCount} packages).");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Hardware", "The driver backup failed", ex);
            _setShellStatus($"Driver backup failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private void OpenDriverBackupFolder(DriverBackupRecord? backup)
    {
        if (!ShellLauncher.OpenLocalPath(backup?.BackupPath, GetDriverBackupsRoot(), mustBeDirectory: true, out var error))
        {
            _setShellStatus($"Could not open driver backup folder: {error}");
        }
    }

    private static string GetDriverBackupsRoot() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LocalGuard",
        "driver-backups");

    private void RefreshFilteredDrivers()
    {
        FilteredDrivers.Clear();
        if (_snapshot is null)
        {
            DriversCountDisplay = "0 drivers";
            DriversEmptyMessage = "Not scanned yet. Run a local scan from the sidebar to list device drivers.";
            return;
        }

        var q = (DriverSearchQuery ?? string.Empty).Trim();
        var filtered = _snapshot.HardwareInfo.Drivers.Where(d =>
            string.IsNullOrEmpty(q) ||
            d.DeviceName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.Provider.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.Version.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        var agingCount = _snapshot.HardwareInfo.Drivers.Count(d => d.IsAgingThirdPartyDriver);
        foreach (var d in filtered) FilteredDrivers.Add(d);
        DriversCountDisplay = $"{filtered.Count} of {_snapshot.HardwareInfo.Drivers.Count} drivers · {agingCount} not from Microsoft and over 3 years old";
        DriversEmptyMessage = !string.IsNullOrEmpty(q)
            ? $"No drivers match \"{q}\"."
            : "Detailed driver inventory requires an elevated check or is unavailable on this host.";
    }
}
