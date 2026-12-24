using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform;

public sealed record BatchProgressEvent(
    int CurrentIndex,
    int TotalCount,
    string PackageName,
    string Source,
    string State,
    string Detail);

public sealed class MaintenanceExecutionService
{
    private readonly IBrokerClient _broker;
    private readonly PackageAdapterRegistry _registry;
    private readonly LocalGuardDb _db;
    private readonly UpdateBatchRunner _runner;
    private readonly UpdateAftercare _aftercare;
    private readonly Func<double?> _freeSystemDriveGb;
    private readonly IOpenApps _openApps;
    private readonly Func<string, bool> _isRunning;

    public MaintenanceExecutionService(
        IBrokerClient broker,
        PackageAdapterRegistry registry,
        LocalGuardDb db,
        ILocalGuardLogger? logger = null,
        Func<double?>? freeSystemDriveGb = null,
        IOpenApps? openApps = null,
        ICrashRecords? crashes = null,
        TimeSpan? watchFor = null,
        Func<string, bool>? isRunning = null)
    {
        ArgumentNullException.ThrowIfNull(broker);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(db);
        _broker = broker;
        _registry = registry;
        _db = db;
        _isRunning = isRunning ?? IsRunning;
        logger ??= NullLocalGuardLogger.Instance;
        _openApps = openApps ?? new OpenApps(logger);
        _runner = new UpdateBatchRunner(broker, registry, _openApps);
        _aftercare = new UpdateAftercare(
            new UpdateStartCheck(_openApps, crashes ?? new WindowsCrashRecords(logger), watchFor ?? UpdateStartCheck.DefaultWatch),
            new UpdateVerifier(db, logger, _openApps),
            new PackageRollback(broker, registry, db),
            db);
        _freeSystemDriveGb = freeSystemDriveGb ?? UpdateSafeguards.ReadFreeSystemDriveGb;
    }

    /// <summary>Looks again whether the programs that lock this update are still open. The scan can be hours old.</summary>
    public void LookAgainWhatIsOpen(PendingUpdateItem update)
    {
        ArgumentNullException.ThrowIfNull(update);
        update.BlockedBy.RemoveAll(program => !_isRunning(program));
    }

    internal const string CannotUpdate = "LocalGuard cannot update this one itself. Look for the update in the app.";

    private static bool IsRunning(string program)
    {
        var found = System.Diagnostics.Process.GetProcessesByName(program);
        foreach (var process in found) process.Dispose();
        return found.Length > 0;
    }

    /// <summary>Names of the apps among these updates that have a window open right now.</summary>
    public Task<List<string>> FindOpenAppsAsync(IReadOnlyList<PendingUpdateItem> updates) => Task.Run(() => updates
        .Select(u => (u.Name, Open: u.InstallFolder is { } folder ? _openApps.Find(folder).Where(a => a.IsVisible).ToList() : []))
        .Where(u => u.Open.Count > 0)
        .Select(u => u.Open.Exists(a => a.HasWindow) ? u.Name : $"{u.Name} (icon next to the clock)")
        .ToList());

    /// <summary>Asks the app in this folder to close, never by force. False when it is still open afterwards.</summary>
    public async Task<bool> CloseAppAsync(string folder, CancellationToken ct)
    {
        var open = await Task.Run(() => _openApps.Find(folder).Where(a => a.IsVisible).ToList(), ct).ConfigureAwait(false);
        return open.Count == 0 || await _openApps.CloseAsync(open, ct).ConfigureAwait(false);
    }

    public async Task<BatchExecutionReport> ExecutePlanAsync(
        MaintenancePlan plan,
        Action<BatchProgressEvent>? onProgress = null,
        UpdateSafeguards? safeguards = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        safeguards ??= new UpdateSafeguards();

        var report = new BatchExecutionReport { StartedUtc = DateTimeOffset.UtcNow };
        foreach (var item in plan.Items.Where(i => i.Disposition != PlanItemDisposition.WillUpdate).OrderBy(i => i.Order))
        {
            var deferred = item.Disposition == PlanItemDisposition.DeferredByLock;
            if (deferred) report.DeferredCount++;
            else report.LeftForLaterCount++;
            report.Items.Add(new BatchExecutionItem
            {
                Name = item.Update.Name,
                Id = item.Update.Id,
                Source = item.Update.Source,
                Outcome = deferred ? "Deferred" : "Left for later",
                Details = item.Reason
            });
        }

        report.SafetyBlockedReason = GetLowDiskReason(safeguards);
        if (report.SafetyBlockedReason is not null)
        {
            report.CompletedUtc = DateTimeOffset.UtcNow;
            RecordPlanAudit(plan, report, "BlockedBySafetyGuard");
            return report;
        }

        var approved = plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).OrderBy(i => i.Order).ToList();
        var batch = await _runner.RunAsync(approved, ShouldCreateRestorePoint(safeguards), onProgress, null, ct, safeguards.CloseOpenApps, safeguards.AlsoDo).ConfigureAwait(false);
        report.AlsoDone.AddRange(batch.AlsoDone);
        await _aftercare.RunAsync(batch.Items, safeguards.OpenToTest, safeguards.GoBackWhenBroken, mayAskForAdmin: true).ConfigureAwait(false);

        if (batch.RestorePointWarning is not null) report.SafetyWarnings.Add(batch.RestorePointWarning);
        report.Items.AddRange(batch.Items.Select(ToReportItem));
        report.SucceededCount = batch.Items.Count(i => i.Outcome == UpdateOutcome.Succeeded);
        report.FailedCount = batch.Items.Count(i => i.Outcome == UpdateOutcome.Failed);
        report.CancelledCount = batch.Items.Count(i => i.Outcome == UpdateOutcome.Cancelled);
        report.SkippedCount = batch.Items.Count(i => i.Outcome == UpdateOutcome.Skipped);
        report.CompletedUtc = DateTimeOffset.UtcNow;
        RecordPlanAudit(plan, report, UpdateVerifier.SummarizeStatus(batch));
        return report;
    }

    public async Task<BatchExecutionItem> UpgradeSingleItemAsync(
        PendingUpdateItem item,
        UpdateSafeguards? safeguards = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        safeguards ??= new UpdateSafeguards();

        LookAgainWhatIsOpen(item);
        if (item.IsBlockedByRunningProcess) return NotRun(item, "Deferred", item.BlockingReason);

        var adapter = _registry.FindAdapter(item.Source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade))
        {
            return NotRun(item, "Skipped", CannotUpdate);
        }

        if (GetLowDiskReason(safeguards) is { } blocked)
        {
            return NotRun(item, "Blocked", blocked);
        }

        var planItem = new MaintenancePlanItem { Order = 1, Update = item, Reason = "The person chose this update" };
        var batch = await _runner.RunAsync([planItem], ShouldCreateRestorePoint(safeguards), null, null, ct, safeguards.CloseOpenApps).ConfigureAwait(false);
        await _aftercare.RunAsync(batch.Items, safeguards.OpenToTest, safeguards.GoBackWhenBroken, mayAskForAdmin: true).ConfigureAwait(false);

        var result = batch.Items[0];
        if (batch.RestorePointWarning is not null) result.Details = $"{result.Details} {batch.RestorePointWarning}";
        _db.AppendAudit(new AuditRecord
        {
            Source = "MaintenanceExecution",
            Action = $"Upgrade_{adapter.Id}",
            Target = SecretRedactor.Redact(item.Id),
            Reason = $"The person chose this update ({item.CurrentVersion} → {item.AvailableVersion})",
            PrivilegeLevel = item.SuggestedBrokerAction.HasValue ? "Elevated" : "StandardUser",
            Result = result.Outcome.ToString(),
            VerificationStatus = result.Outcome == UpdateOutcome.Succeeded
                ? (result.Verified ? "Verified" : "Unverified")
                : result.Outcome.ToString(),
            Details = result.Details
        });
        return ToReportItem(result);
    }

    private static bool ShouldCreateRestorePoint(UpdateSafeguards safeguards) =>
        safeguards.CreateRestorePoint && safeguards.SystemRestoreEnabled != false && OperatingSystem.IsWindows();

    private string? GetLowDiskReason(UpdateSafeguards safeguards)
    {
        var free = _freeSystemDriveGb();
        return free < safeguards.MinFreeSystemDriveGb
            ? string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Nothing was updated: the system drive has only {free:F1} GB free, and updates need at least {safeguards.MinFreeSystemDriveGb:F1} GB.")
            : null;
    }

    private static BatchExecutionItem NotRun(PendingUpdateItem item, string outcome, string details) => new()
    {
        Name = item.Name,
        Id = item.Id,
        Source = item.Source,
        Outcome = outcome,
        Details = details
    };

    private static BatchExecutionItem ToReportItem(UpdateItemResult result) => new()
    {
        Name = result.Update.Name,
        Id = result.Update.Id,
        Source = result.Update.Source,
        Outcome = result.Outcome.ToString(),
        Verified = result.Verified,
        NeedsReopen = result.NeedsReopen,
        NeedsRestart = result.NeedsRestart,
        WentBack = result.WentBack,
        Details = result.Details
    };

    /// <summary>Every number that is not zero, so a failure is never left out.</summary>
    internal static string Describe(BatchExecutionReport report)
    {
        (int Count, string Text)[] parts =
        [
            (report.SucceededCount, "installed"), (report.FailedCount, "failed"), (report.CancelledCount, "stopped"),
            (report.DeferredCount, "put off"), (report.LeftForLaterCount, "left for later"), (report.SkippedCount, "left out")
        ];
        var said = parts.Where(p => p.Count > 0).Select(p => $"{p.Count} {p.Text}").ToList();
        return said.Count == 0 ? "Nothing to install" : string.Join(", ", said);
    }

    private void RecordPlanAudit(MaintenancePlan plan, BatchExecutionReport report, string status) =>
        _db.AppendAudit(new AuditRecord
        {
            Source = "MaintenanceExecution",
            Action = "ApplyUpdatePlan",
            Target = plan.ApprovedCount == 1 ? "1 update" : $"{plan.ApprovedCount} updates",
            Reason = $"The person started the updates. Chosen: {plan.Choices}.",
            PrivilegeLevel = "MixedStandardAndBroker",
            Result = Describe(report),
            VerificationStatus = status,
            Details = report.SafetyBlockedReason ?? string.Join(" ", report.SafetyWarnings)
        });

    public async Task<AdapterExecutionResult> UninstallPackageAsync(
        string source,
        string packageId,
        Func<CancellationToken, Task<string?>>? findProblem = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(packageId))
        {
            return new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 2,
                Summary = "This app has no name that a package manager knows, so it cannot be uninstalled here."
            };
        }

        var adapter = _registry.FindAdapter(source);
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Uninstall))
        {
            return new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1,
                Summary = "LocalGuard cannot uninstall this one itself."
            };
        }

        AdapterExecutionResult res;
        try
        {
            res = await adapter.UninstallAsync(packageId, _broker, null, ct).ConfigureAwait(false);
            if (res.Succeeded && findProblem is not null && await findProblem(ct).ConfigureAwait(false) is { } problem) (res.Succeeded, res.Summary) = (false, problem);
        }
        catch (OperationCanceledException)
        {
            // Quiet: the result is recorded below
            res = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1223,
                Summary = $"The uninstall of {packageId} was stopped."
            };
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Uninstall", "The uninstall failed", ex);
            res = new AdapterExecutionResult
            {
                Succeeded = false,
                ExitCode = 1,
                Summary = $"{packageId} could not be uninstalled: {ex.Message}"
            };
        }

        _db.AppendAudit(new AuditRecord
        {
            Source = "MaintenanceExecution",
            Action = $"Uninstall_{adapter.Id}",
            Target = SecretRedactor.Redact(packageId),
            Reason = "The person chose to uninstall it",
            PrivilegeLevel = res.UsedAdmin ? "Elevated" : "StandardUser",
            Result = res.Succeeded ? "Succeeded" : "Failed",
            VerificationStatus = res.Succeeded ? "Completed" : "Failed",
            Details = SecretRedactor.Redact(res.Summary)
        });
        return res;
    }
}
