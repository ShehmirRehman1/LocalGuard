using System.Globalization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;

namespace LocalGuard.App.ViewModels;

/// <summary>The online check that is started by the timer or the tray menu, when the window may be hidden.</summary>
public sealed partial class MainViewModel
{
    private const string LogPath = "activity/log";

    private readonly AttackAlertSender _attackAlerts;
    private DeviceScanSnapshot? _lastScan;

    private const string LastOnlineCheck = "background.last_online_check_utc";

    /// <summary>Counts from the last online check, also one from an earlier start, so a PC that is switched off every day is checked too.</summary>
    public bool IsBackgroundCheckDue(DateTimeOffset now)
    {
        var hours = Settings.BackgroundCheckIntervalHours;
        if (hours <= 0 || IsScanning) return false;
        if (!DateTimeOffset.TryParse(_db.GetSetting(LastOnlineCheck), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var last)) return true;
        return last > now || now - last >= TimeSpan.FromHours(hours);
    }

    /// <summary>For failures that no page expected.</summary>
    public void ReportFailedAction(Exception problem)
    {
        ArgumentNullException.ThrowIfNull(problem);
        NotifyToast($"This did not work: {problem.Message} {AppGuide.PlaceOf(ScreenNames.Activity, TabNames.Log)} has the details.", ToastSeverity.Error, LogPath);
    }

    // Written before the check, so one that fails is tried again after the interval and not every few minutes
    private void RememberOnlineCheck() => _db.SetSetting(LastOnlineCheck, DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));

    public async Task RunBackgroundCheckAsync()
    {
        var before = _lastScan;
        await RunOnlineUpdateScanAsync();
        if (_lastScan is { } scan && !ReferenceEquals(scan, before)) await _attackAlerts.AlertAsync(scan);
    }

    /// <summary>LocalGuard was opened again by its own installer.</summary>
    public void ReportOwnUpdate()
    {
        AppUpdateService.RemoveInstallers(Path.Combine(_db.Folder, "Updates"));
        var text = $"LocalGuard was updated to version {AppVersionInfo.CurrentVersion}.";
        _db.AppendAudit(new AuditRecord { Source = "AppUpdates", Action = "OwnUpdateFinished", Target = AppVersionInfo.CurrentVersion, Reason = "Opened again by its own installer", Result = "Succeeded", VerificationStatus = "Verified", Details = text });
        NotifyToast(text, ToastSeverity.Success);
    }
}
