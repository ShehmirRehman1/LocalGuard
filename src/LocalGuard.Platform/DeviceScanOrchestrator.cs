using LocalGuard.Core.Guide;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Trends;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Linux;
using LocalGuard.Platform.MacOS;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform;

public sealed class DeviceScanOrchestrator
{
    private readonly IOsAndHardwareProvider _osHardware;
    private readonly ISecurityPostureProvider _security;
    private readonly ISoftwareInventoryProvider _software;
    private readonly IUpdateProvider _updates;
    private readonly IDiagnosticsProvider _diagnostics;
    private readonly IRecoveryProvider _recovery;
    private readonly LocalAdvisoryService _advisories;
    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;
    private readonly ICrashRecords _crashes;
    private readonly INetworkProvider? _network;

    public DeviceScanOrchestrator(
        IOsAndHardwareProvider osHardware,
        ISecurityPostureProvider security,
        ISoftwareInventoryProvider software,
        IUpdateProvider updates,
        IDiagnosticsProvider diagnostics,
        IRecoveryProvider recovery,
        LocalAdvisoryService advisories,
        LocalGuardDb db,
        ILocalGuardLogger? logger = null,
        ICrashRecords? crashes = null,
        INetworkProvider? network = null)
    {
        _osHardware = osHardware;
        _security = security;
        _software = software;
        _updates = updates;
        _diagnostics = diagnostics;
        _recovery = recovery;
        _advisories = advisories;
        _db = db;
        _logger = logger ?? NullLocalGuardLogger.Instance;
        _crashes = crashes ?? new WindowsCrashRecords(_logger);
        _network = network;
    }

    public async Task<(DeviceScanSnapshot Snapshot, SnapshotDiff? Diff)> RunScanAsync(
        bool includeOnlineChecks = false,
        int maxSnapshotsRetained = 30,
        Action<string>? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        var ledger = new ScanLedger(ScanLedger.CurrentPlatform);
        var snapshot = new DeviceScanSnapshot { TimestampUtc = DateTimeOffset.UtcNow, IsElevated = IsCurrentProcessElevated() };
        using var run = RunContext.Begin(snapshot.Id, _logger, ledger, cancellationToken);
        _logger.Log(new LogEvent(LogLevel.Info, "scan.start", "Scanner", $"LocalGuard {AppVersionInfo.CurrentVersion} starts a scan {(includeOnlineChecks ? "with" : "without")} internet checks. {ledger.ToCoverage().Checks.Count} checks are planned, plus one for each package manager."));
        try
        {
            return await RunAsync(snapshot, ledger, includeOnlineChecks, maxSnapshotsRetained, onProgress, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var isStopped = cancellationToken.IsCancellationRequested;
            _logger.Log(new LogEvent(isStopped ? LogLevel.Warn : LogLevel.Error, "scan.end", "Scanner", isStopped ? "The scan was stopped. Nothing was saved." : "The scan failed. Nothing was saved.") { Outcome = isStopped ? "Cancelled" : "Failed", Exception = ex });
            throw;
        }
    }

    private async Task<(DeviceScanSnapshot Snapshot, SnapshotDiff? Diff)> RunAsync(
        DeviceScanSnapshot snapshot,
        ScanLedger ledger,
        bool includeOnlineChecks,
        int maxSnapshotsRetained,
        Action<string>? onProgress,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        onProgress?.Invoke("Checking system health, security & storage…");

        var history = _db.GetRecentSnapshots(Math.Max(2, maxSnapshotsRetained));
        var previous = history.FirstOrDefault();

        var osTask = _osHardware.CollectAsync(cancellationToken);
        var secTask = _security.CollectAsync(cancellationToken);
        var softTask = _software.CollectAsync(cancellationToken);
        var diagTask = _diagnostics.CollectAsync(cancellationToken);
        var recTask = _recovery.CollectAsync(cancellationToken);

        var netTask = _network?.CollectAsync(_db.IsOwnNetwork, cancellationToken) ?? Task.FromResult(new NetworkInfo());

        await Task.WhenAll(osTask, secTask, softTask, diagTask, recTask, netTask).ConfigureAwait(false);

        var (os, hardware) = await osTask.ConfigureAwait(false);
        var security = await secTask.ConfigureAwait(false);
        var software = await softTask.ConfigureAwait(false);
        var diagnostics = await diagTask.ConfigureAwait(false);
        var recovery = await recTask.ConfigureAwait(false);
        var network = await netTask.ConfigureAwait(false);

        onProgress?.Invoke("Analyzing overlaps & security advisories…");
        Checks.Run("software.duplicates", check =>
        {
            SameApp.Connect(software.Applications);
            software.Overlaps = SoftwareIdentityResolver.DetectOverlaps(software.Applications);
            check.Found(software.Overlaps.Count);
        });

        onProgress?.Invoke(includeOnlineChecks
            ? "Checking online updates across installed managers…"
            : "Finishing local health summary…");
        var updatesTask = _updates.CheckUpdatesAsync(includeOnlineChecks, diagnostics.RunningLockProcesses, cancellationToken);
        var uncoveredTask = includeOnlineChecks ? _updates.FindUncoveredAsync(software.Applications, cancellationToken) : Task.FromResult(new List<UncoveredApp>());
        await Task.WhenAll(updatesTask, uncoveredTask).ConfigureAwait(false);
        var updates = await updatesTask.ConfigureAwait(false);
        updates.Uncovered = await uncoveredTask.ConfigureAwait(false);

        InstallFolders.Apply(updates.PendingUpdates, software.Applications);

        await Checks.RunAsync("updates.crashes", check => FindCrashesAfterUpdatesAsync(updates, check, cancellationToken)).ConfigureAwait(false);

        if (includeOnlineChecks)
        {
            onProgress?.Invoke("Checking for newly found security holes…");
            await _advisories.RefreshHoleFeedIfStaleAsync(cancellationToken).ConfigureAwait(false);
        }

        _advisories.ApplyTo(security, software, os, updates);

        var adapterDiag = new List<AdapterHealthRecord>();
        if (OperatingSystem.IsWindows() && _software is WindowsSoftwareInventoryProvider winSoft)
            adapterDiag.AddRange(winSoft.LastAdapterDiagnostics);
        else if (OperatingSystem.IsMacOS() && _software is MacSoftwareInventoryProvider macSoft)
            adapterDiag.AddRange(macSoft.LastAdapterDiagnostics);
        else if (_software is LinuxSoftwareInventoryProvider linSoft)
            adapterDiag.AddRange(linSoft.LastAdapterDiagnostics);

        if (_updates is RegistryUpdateProvider regUpd)
            adapterDiag.AddRange(regUpd.LastAdapterDiagnostics);

        snapshot.OsPlatform = os.Platform;
        snapshot.OsInfo = os;
        snapshot.HardwareInfo = hardware;
        snapshot.SecurityPosture = security;
        snapshot.Network = network;
        if (_network is not null) _db.RememberNetwork(network, snapshot.TimestampUtc, ledger.ToCoverage().Checks.Exists(c => c is { Id: "network.doors", IsAnswered: true }));
        snapshot.SoftwareInventory = software;
        snapshot.Diagnostics = diagnostics;
        snapshot.Updates = updates;
        snapshot.RecoveryInfo = recovery;
        snapshot.AdapterDiagnostics = adapterDiag;

        var hasAdminAnswers = _db.GetPrivilegedHardwareProbe() is { Length: > 0 } saved && PrivilegedProbeApplier.TryApplyJson(snapshot, saved);
        ledger.ApplyResults(security.Checks);
        if (hasAdminAnswers) ledger.ApplyAdminAnswers(hardware);
        RememberDriveHealth(hardware);
        if (includeOnlineChecks) _db.TrackUpdates(updates.PendingUpdates, snapshot.TimestampUtc);

        var (overall, findings) = DiagnosticRuleEngine.Evaluate(snapshot);
        snapshot.OverallStatus = overall;
        snapshot.Findings = findings;
        ledger.ApplyFindings(findings);
        snapshot.Coverage = ledger.ToCoverage();
        RememberHoles(snapshot);

        var trendInput = new List<DeviceScanSnapshot>(history.Count + 1) { snapshot };
        trendInput.AddRange(history);
        snapshot.TrendReport = TrendAnalysisService.Analyze(trendInput);

        snapshot.DurationMs = sw.ElapsedMilliseconds;
        _db.SaveSnapshot(snapshot, maxSnapshotsRetained);

        var diff = previous is null ? null : SnapshotDiffService.Compare(previous, snapshot);

        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = snapshot.TimestampUtc,
            Source = "Scanner",
            Action = includeOnlineChecks ? "DeviceScanOnline" : "DeviceScanOffline",
            Target = "This PC",
            Reason = "User or automated device health scan",
            PrivilegeLevel = snapshot.IsElevated ? "Elevated" : "StandardUser",
            Result = $"{snapshot.SoftwareInventory.Apps().Count} apps, {(snapshot.Findings.Count == 1 ? "1 problem" : $"{snapshot.Findings.Count} problems")}",
            VerificationStatus = snapshot.Coverage.IsComplete ? "Verified" : "Partial",
            Details = $"{snapshot.Coverage.Headline} It took {snapshot.DurationMs / 1000.0:F1} seconds. Waiting updates: {snapshot.Updates.PendingUpdates.Count}. Apps installed twice: {snapshot.SoftwareInventory.Overlaps.Count}. Known holes: {security.AdvisoryMatches.Count}."
        });

        _logger.Log(new LogEvent(snapshot.Coverage.IsComplete ? LogLevel.Info : LogLevel.Warn, "scan.end", "Scanner", $"{snapshot.Coverage.Headline} {string.Join(" ", snapshot.Coverage.Gaps.Select(g => $"{g.Title}: {g.Reason}"))}".Trim())
        {
            Outcome = snapshot.Coverage.IsComplete ? "Complete" : "Partial", DurationMs = snapshot.DurationMs
        });
        return (snapshot, diff);
    }

    private async Task FindCrashesAfterUpdatesAsync(UpdateSummary updates, CheckScope check, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var watched = now.AddDays(-CrashesAfterUpdates.WatchedDays);
        var records = _db.GetRecentRollbackRecords(200).FindAll(r => r.InstallFolder is not null);
        var recent = records.FindAll(r => !r.RolledBack && r.TimestampUtc >= watched);
        check.Found(recent.Count);
        if (recent.Count == 0) return;

        var before = recent.Min(r => r.TimestampUtc).AddDays(-CrashesAfterUpdates.WatchedDays);
        if (await _crashes.ReadAsync(before, ct).ConfigureAwait(false) is not { } log)
        {
            check.CouldNotCheck("Windows' record of crashes could not be read.");
            return;
        }

        if (log.KeptSince is null || log.KeptSince > before) check.Limit("Windows no longer has all crash records of the two weeks before the updates, so an app may have crashed before too.");
        updates.CrashingSinceUpdate = CrashesAfterUpdates.Find(records, log.Crashes, now);
    }

    private void RememberHoles(DeviceScanSnapshot snapshot)
    {
        _db.RecordHoles(snapshot.SecurityPosture, snapshot.Coverage, snapshot.TimestampUtc);
        foreach (var closed in snapshot.SecurityPosture.ClosedHoles.Where(h => h.ClosedUtc == snapshot.TimestampUtc))
        {
            _logger.Info("Security", $"{Words.Count(closed.CveIds.Count, "hole")} in {closed.ProductName} closed ({closed.Outcome}): {closed.FromVersion} -> {closed.ToVersion}");
        }
    }

    private void RememberDriveHealth(HardwareInfo hardware)
    {
        var readings = hardware.Disks.Select(DriveHealthHistory.ToReading).OfType<DriveHealthReading>().ToList();
        if (readings.Count == 0) return;

        _db.SaveDriveReadings(readings);
        var present = readings.Select(r => r.DriveKey).ToHashSet(StringComparer.Ordinal);
        hardware.DriveTrends = _db.GetDriveReadings()
            .Where(r => present.Contains(r.DriveKey))
            .GroupBy(r => r.DriveKey, StringComparer.Ordinal)
            .Select(g => DriveHealthHistory.Assess(g.ToList()))
            .OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool IsCurrentProcessElevated()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (System.Security.SecurityException ex)
            {
                RunContext.Log.Warn("Scanner", "Could not find out whether LocalGuard runs as administrator", ex);
                return false;
            }
        }
        try
        {
            return GetEffectiveUid() == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Quiet: another way of finding out follows
            return Environment.UserName.Equals("root", StringComparison.Ordinal);
        }
    }

    [DllImport("libc", EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint GetEffectiveUid();
}
