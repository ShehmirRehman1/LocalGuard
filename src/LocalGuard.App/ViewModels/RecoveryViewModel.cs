using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed partial class RecoveryViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly SetupInstaller _setup;
    private readonly Func<ActionConfirmationSpec, Task<bool>> _confirmSpec;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private ScanCoverage _coverage = new();
    [ObservableProperty] private string _systemRestoreSummaryText = "Unknown";
    [ObservableProperty] private string _activeSubView = "Restore";

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    public ObservableCollection<RestorePointInfo> RestorePoints { get; } = [];

    public RecoveryViewModel(
        LocalGuardDb db,
        Func<BrokerActionId, string?, string, Task> runBroker,
        SetupInstaller setup,
        Func<ActionConfirmationSpec, Task<bool>> confirmSpec,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action onHistoryChanged)
    {
        _db = db;
        _runBroker = runBroker;
        _setup = setup;
        _confirmSpec = confirmSpec;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;

        ReloadBaselines();
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        Coverage = snapshot.Coverage;
        _snapshot = snapshot;
        SystemRestoreSummaryText = snapshot.RecoveryInfo.SystemRestoreSummary;
        ViewModelHelpers.ReplaceCollection(RestorePoints, snapshot.RecoveryInfo.RestorePoints ?? []);
        ReloadBaselines();
    }

    [RelayCommand] private Task RunCreateRestorePointAsync() => _runBroker(BrokerActionId.CreateRestorePoint, null, "Create System Restore point");
}
