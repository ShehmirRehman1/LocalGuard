using LocalGuard.Core.Models;
using LocalGuard.Core.Advisories;

namespace LocalGuard.App.ViewModels;

/// <summary>The online check that is started by the timer or the tray menu, when the window may be hidden.</summary>
public sealed partial class MainViewModel
{
    private readonly AttackAlertSender _attackAlerts;
    private DeviceScanSnapshot? _lastScan;

    public async Task RunBackgroundCheckAsync()
    {
        var before = _lastScan;
        await RunOnlineScanOnceAsync();
        if (_lastScan is { } scan && !ReferenceEquals(scan, before)) await _attackAlerts.AlertAsync(scan);
    }
}
