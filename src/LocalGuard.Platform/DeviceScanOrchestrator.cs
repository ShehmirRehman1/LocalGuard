using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Graph;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Trends;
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

    public DeviceScanOrchestrator(
        IOsAndHardwareProvider osHardware,
        ISecurityPostureProvider security,
        ISoftwareInventoryProvider software,
        IUpdateProvider updates,
        IDiagnosticsProvider diagnostics,
        IRecoveryProvider recovery,
        LocalAdvisoryService advisories,
        LocalGuardDb db,
        ILocalGuardLogger? logger = null)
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
    }

    public async Task<(DeviceScanSnapshot Snapshot, SnapshotDiff? Diff)> RunScanAsync(
        bool includeOnlineChecks = false,
        int maxSnapshotsRetained = 30,
        Action<string>? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        _logger.Info("Scanner", $"Starting device scan (online={includeOnlineChecks})");
        onProgress?.Invoke("Checking system health, security & storage…");

        var history = _db.GetRecentSnapshots(Math.Max(2, maxSnapshotsRetained));
        var previous = history.FirstOrDefault();

        var osTask = _osHardware.CollectAsync(cancellationToken);
        var secTask = _security.CollectAsync(cancellationToken);
        var softTask = _software.CollectAsync(cancellationToken);
        var diagTask = _diagnostics.CollectAsync(cancellationToken);
        var recTask = _recovery.CollectAsync(cancellationToken);

        await Task.WhenAll(osTask, secTask, softTask, diagTask, recTask).ConfigureAwait(false);

        var (os, hardware) = await osTask.ConfigureAwait(false);
        var security = await secTask.ConfigureAwait(false);
        var software = await softTask.ConfigureAwait(false);
        var diagnostics = await diagTask.ConfigureAwait(false);
        var recovery = await recTask.ConfigureAwait(false);

        onProgress?.Invoke("Analyzing overlaps & security advisories…");
        software.Overlaps = SoftwareIdentityResolver.DetectOverlaps(software.Applications);

        var (advisoryMatches, catalogUpdated) = _advisories.EvaluateAdvisories(software, os);
        security.AdvisoryMatches = advisoryMatches;
        security.AdvisoryCatalogUpdatedUtc = catalogUpdated;

        onProgress?.Invoke(includeOnlineChecks
            ? "Checking online updates across installed managers…"
            : "Finishing local health summary…");
        var updates = await _updates.CheckUpdatesAsync(
            includeOnlineChecks,
            diagnostics.RunningLockProcesses,
            cancellationToken).ConfigureAwait(false);

        sw.Stop();

        var adapterDiag = new List<AdapterHealthRecord>();
        if (OperatingSystem.IsWindows() && _software is WindowsSoftwareInventoryProvider winSoft)
            adapterDiag.AddRange(winSoft.LastAdapterDiagnostics);
        else if (OperatingSystem.IsMacOS() && _software is MacSoftwareInventoryProvider macSoft)
            adapterDiag.AddRange(macSoft.LastAdapterDiagnostics);
        else if (_software is LinuxSoftwareInventoryProvider linSoft)
            adapterDiag.AddRange(linSoft.LastAdapterDiagnostics);

        if (_updates is RegistryUpdateProvider regUpd)
            adapterDiag.AddRange(regUpd.LastAdapterDiagnostics);

        var snapshot = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            MachineName = Environment.MachineName,
            UserName = Environment.UserName,
            OsPlatform = os.Platform,
            IsElevated = IsCurrentProcessElevated(),
            DurationMs = sw.ElapsedMilliseconds,
            OsInfo = os,
            HardwareInfo = hardware,
            SecurityPosture = security,
            SoftwareInventory = software,
            Diagnostics = diagnostics,
            Updates = updates,
            RecoveryInfo = recovery,
            AdapterDiagnostics = adapterDiag
        };

        var cachedProbe = _db.GetPrivilegedHardwareProbe();
        if (!string.IsNullOrWhiteSpace(cachedProbe))
        {
            PrivilegedProbeApplier.TryApplyJson(snapshot, cachedProbe);
        }

        snapshot.KnowledgeGraph = WorkstationKnowledgeGraphService.Build(snapshot);

        var (overall, findings) = DiagnosticRuleEngine.Evaluate(snapshot);
        snapshot.OverallStatus = overall;
        snapshot.Findings = findings;

        var trendInput = new List<DeviceScanSnapshot>(history.Count + 1) { snapshot };
        trendInput.AddRange(history);
        snapshot.TrendReport = TrendAnalysisService.Analyze(trendInput);

        _db.SaveSnapshot(snapshot, maxSnapshotsRetained);
        _db.SaveKnowledgeGraph(snapshot.Id, snapshot.KnowledgeGraph);

        var diff = previous is null ? null : SnapshotDiffService.Compare(previous, snapshot);

        _db.AppendAudit(new AuditRecord
        {
            TimestampUtc = snapshot.TimestampUtc,
            Source = "Scanner",
            Action = includeOnlineChecks ? "DeviceScanOnline" : "DeviceScanOffline",
            Target = snapshot.MachineName,
            Reason = "User or automated device health scan",
            PrivilegeLevel = snapshot.IsElevated ? "Elevated" : "StandardUser",
            Result = $"Status={snapshot.OverallStatus}; Apps={snapshot.SoftwareInventory.Applications.Count}; Findings={snapshot.Findings.Count}",
            VerificationStatus = "Verified",
            Details = $"Duration={snapshot.DurationMs}ms; Overlaps={snapshot.SoftwareInventory.Overlaps.Count}; PendingUpdates={snapshot.Updates.PendingUpdates.Count}; Advisories={advisoryMatches.Count}"
        });

        _logger.Info("Scanner", $"Completed device scan in {snapshot.DurationMs}ms: Status={snapshot.OverallStatus}, Apps={snapshot.SoftwareInventory.Applications.Count}, Findings={snapshot.Findings.Count}");
        return (snapshot, diff);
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
            catch { return false; }
        }
        try
        {
            return GetEffectiveUid() == 0;
        }
        catch
        {
            return Environment.UserName.Equals("root", StringComparison.Ordinal);
        }
    }

    [DllImport("libc", EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern uint GetEffectiveUid();
}
