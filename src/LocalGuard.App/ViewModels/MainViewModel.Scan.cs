using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Pages;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>Scanning, and making sure that only one thing runs at a time.</summary>
public sealed partial class MainViewModel
{
    [RelayCommand]
    private Task RunQuickLocalScanAsync() => ScanAsync(Settings.ScansOnline);

    private Task RunOnlineUpdateScanAsync() => ScanAsync(isOnline: true);

    private async Task ScanAsync(bool isOnline)
    {
        if (!TryAcquireBusy()) return;
        _activeScanCts = new CancellationTokenSource();
        var wasStopped = false;
        try
        {
            await RunScanCoreAsync(isOnline, _activeScanCts.Token);
            wasStopped = _activeScanCts.IsCancellationRequested;
        }
        finally
        {
            _activeScanCts.Dispose();
            _activeScanCts = null;
            ReleaseBusy();
        }

        if (isOnline && !wasStopped && Settings.CheckAppUpdatesOnOnlineScan) await OwnUpdate.CheckAsync(isQuiet: true);
    }

    private Task RefreshScanAsync() => RunScanCoreAsync(LooksOnlineAgain(Settings.ScansOnline, _shownSnapshot));

    private const string IsBusy = "Another LocalGuard task is currently running. Please wait a moment.";

    /// <summary>Asks before LocalGuard ends in the middle of a change. A scan only looks, so it may end at any time.</summary>
    internal async Task<bool> MayQuitAsync() =>
        !IsScanning || _activeScanCts is not null || await ConfirmAsync(new Question
        {
            Title = "Quit in the middle of this?", Target = ActiveOperationText.TrimEnd('…', '.'), IsDestructive = true,
            WhatChanges = "LocalGuard ends now and does not check how this turns out. An installer that is already open goes on by itself.", Stays = "Everything that is already done.",
            Permission = "No permission needed.", Undo = "Open LocalGuard again and scan. It shows what is really installed.", Verb = "Quit"
        });

    internal bool TryAcquireBusy()
    {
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
        _minutesSoFar = 0;
        ActiveOperationText = "Working…";
        IsScanning = true;
        return true;
    }

    internal void ReleaseBusy()
    {
        Interlocked.Exchange(ref _activeMaintenanceLock, null)?.Dispose();
        Interlocked.Exchange(ref _busyGate, 0);
        _activeOpStartedUtc = null;
        ActiveOperationText = string.Empty;
        _progress = null;
        IsScanning = false;
    }

    /// <summary>After a change, the scan looks for the same things as the one on the screen. Without the internet, every update that is still waiting would vanish from the list.</summary>
    internal static bool LooksOnlineAgain(bool always, DeviceScanSnapshot? shown) => always || shown?.Updates.OnlineChecksPerformed == true;

    private ScanProgress? _progress;
    private ScanProgress? _nextProgress;

    /// <summary>Checks end on many threads at once. The window only draws the newest state.</summary>
    internal void ShowProgress(ScanProgress progress)
    {
        if (Interlocked.Exchange(ref _nextProgress, progress) is not null) return;
        Dispatcher.UIThread.Post(() =>
        {
            var newest = Interlocked.Exchange(ref _nextProgress, null);
            if (!IsScanning || newest is null) return;
            _progress = newest;
            ShowWork();
        });
    }

    private async Task RunScanCoreAsync(bool includeOnline, CancellationToken cancellationToken = default)
    {
        ActiveOperationText = "Scanning…";

        try
        {
            if (includeOnline) RememberOnlineCheck();
            var (snapshot, diff) = await _orchestrator.RunScanAsync(
                includeOnline,
                Math.Clamp(Settings.RetentionCount, 5, 200),
                ShowProgress,
                cancellationToken);

            _progress = null;
            ApplySnapshot(snapshot, diff);
            var (text, severity) = Summarize(snapshot, Home.Problems.Count);
            NotifyToast(text, severity, HomePages.Root);
            if (_logger.LostLines > 0) NotifyToast($"The log is not complete. {_logger.LastProblem}", ToastSeverity.Warning, LogPath);
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("App", "The person stopped the scan");
            NotifyToast("The scan was stopped.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            _logger.Error("Scan", "Device scan failed", ex);
            NotifyToast($"The scan did not work: {ex.Message}", ToastSeverity.Error, LogPath);
        }
    }

    /// <summary>One sentence about the scan. It never says that all is well while checks are open.</summary>
    /// <param name="problems">How many Home lists, so both always say the same number.</param>
    internal static (string Text, ToastSeverity Severity) Summarize(DeviceScanSnapshot scan, int problems)
    {
        var closed = scan.SecurityPosture.ClosedHoles.Where(h => h.ClosedUtc == scan.TimestampUtc && h.Outcome != HoleOutcome.ListCorrected).ToList();
        var good = closed.Count == 0 ? string.Empty : $" {Words.Count(closed.Sum(h => h.CveIds.Count), "known vulnerability is", "known vulnerabilities are")} fixed now.";
        return problems > 0
            ? ($"{Words.Count(problems, "problem")}.{good}", scan.OverallStatus == HealthStatus.Critical ? ToastSeverity.Error : ToastSeverity.Warning)
            : scan.Coverage.IsComplete
                ? ($"No problem found.{good}", ToastSeverity.Success)
                : ($"No problem found in what could be checked. {scan.Coverage.Headline}{good}", ToastSeverity.Info);
    }
}
