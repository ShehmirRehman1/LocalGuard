using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>Parts of the Updates page that other parts of the app do for it.</summary>
public sealed record UpdateHelpers
{
    public MakerUpdateService? Makers { get; init; }
    public Func<PackageRollbackRecord, Task<(bool Succeeded, string Message)>> GoBack { get; init; } = _ => Task.FromResult((false, "Going back is not possible here."));

    /// <summary>Empties the ticked caches and says what happened.</summary>
    public Func<CancellationToken, Task<string>>? CleanUp { get; init; }
}

/// <summary>Everything that can be done with updates. The pages show it and the reports use the same plan, so both always agree.</summary>
public sealed partial class UpdatesViewModel : IDisposable
{
    private readonly MaintenanceExecutionService _executor;
    private readonly LocalGuardDb _db;
    private readonly Shell _shell;
    private readonly UpdateHelpers _helpers;
    private CancellationTokenSource? _running;

    public UpdatesViewModel(MaintenanceExecutionService executor, LocalGuardDb db, Shell shell, UpdateHelpers? helpers = null)
    {
        _executor = executor;
        _db = db;
        _shell = shell;
        _helpers = helpers ?? new UpdateHelpers();
        ReadRules();
    }

    /// <summary>Something that a page shows is different now.</summary>
    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public MaintenancePlan Plan { get; private set; } = new();
    public bool HasLookedOnline => Scan?.Updates.OnlineChecksPerformed == true;
    
    /// <summary>What Update All installs.</summary>
    public IReadOnlyList<MaintenancePlanItem> Ready() => [.. Plan.Items.Where(IsReady)];
    public bool IsRunning => _running is not null;

    /// <summary>How the last updates ended, newest first. Empty until something was updated since LocalGuard was opened.</summary>
    public IReadOnlyList<BatchExecutionItem> LastResults { get; private set; } = [];
    public string LastSummary { get; private set; } = string.Empty;

    /// <summary>What is being done with one update right now, by its key.</summary>
    public IReadOnlyDictionary<string, string> Doing => _doing;

    private readonly Dictionary<string, string> _doing = new(StringComparer.OrdinalIgnoreCase);

    public static string KeyOf(PendingUpdateItem update) => $"{update.Source}:{update.Id}";

    public static bool IsReady(MaintenancePlanItem item) => item.Disposition == PlanItemDisposition.WillUpdate && !item.Update.IsBlockedByRunningProcess;

    /// <summary>True when a person may still install it with a click, although LocalGuard does not do it by itself.</summary>
    public static bool CanInstall(MaintenancePlanItem item) => !item.Update.IsBlockedByRunningProcess && !item.Update.IsTruncated && item.Disposition is not (PlanItemDisposition.SkippedOverlap or PlanItemDisposition.NeedsFreshInstall);

    public MaintenancePlanItem? Find(string key) => Plan.Items.Find(i => KeyOf(i.Update).Equals(key, StringComparison.OrdinalIgnoreCase));

    /// <summary>The known hole that this update closes, or null.</summary>
    public VulnerabilityAdvisoryMatch? HoleOf(PendingUpdateItem update) => Scan?.SecurityPosture.AdvisoryMatches
        .Where(h => h.Confidence == AdvisoryConfidence.High && (update.Id.Equals(h.PackageId, StringComparison.OrdinalIgnoreCase) || update.Name.Equals(h.ProductName, StringComparison.OrdinalIgnoreCase)))
        .OrderBy(TodoList.UrgencyOf).FirstOrDefault();

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        Scan = snapshot;
        RebuildPlan();
    }

    public void RebuildPlan()
    {
        ReadRules();
        if (Scan is not null) Plan = UpdatePlanner.ForThisPc(Scan, _db);
        Tell();
    }

    public void Cancel()
    {
        try
        {
            _running?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Quiet: the update has already finished
        }
    }

    public Task UpdateAllAsync() => UpdateAsync([.. Plan.Items.Where(IsReady).Select(i => KeyOf(i.Update))]);

    /// <summary>Installs these updates with one question and at most one permission. Nothing else is touched.</summary>
    public async Task UpdateAsync(IReadOnlyCollection<string> keys)
    {
        var (plan, updates) = PlanFor(keys);
        if (updates.Count == 0)
        {
            _shell.Notify("There is nothing to update here.", ToastSeverity.Info);
            return;
        }

        if (updates.Count == 1)
        {
            await UpdateOneAsync(KeyOf(updates[0]));
            return;
        }

        if (await _shell.Confirm(await AskAsync(updates))) await InstallAsync(plan, updates, [], _ => { });
    }

    /// <summary>Installs these updates and does other administrator steps, all with one question and one permission.</summary>
    /// <param name="ask">Makes the question from the updates that can be installed now.</param>
    /// <param name="agreed">Runs after a yes, right before anything changes.</param>
    /// <param name="alsoDone">Gets the results of the steps.</param>
    internal async Task FixAsync(IReadOnlyCollection<string> keys, IReadOnlyList<BrokerBatchStep> steps, Func<List<PendingUpdateItem>, Task<Question>> ask, Action agreed, Action<IReadOnlyList<BrokerStepResult>> alsoDone)
    {
        var (plan, updates) = PlanFor(keys);
        if (!await _shell.Confirm(await ask(updates))) return;
        agreed();
        if (!await InstallAsync(plan, updates, steps, alsoDone)) alsoDone([.. steps.Select(s => new BrokerStepResult { StepId = s.StepId, Action = s.Action, TargetId = s.TargetId })]);
    }

    private (MaintenancePlan Plan, List<PendingUpdateItem> Updates) PlanFor(IReadOnlyCollection<string> keys)
    {
        var chosen = keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var plan = new MaintenancePlan { Choices = Plan.Choices, Items = [.. Plan.Items.Select(i => Choose(i, chosen.Contains(KeyOf(i.Update))))] };
        return (plan, [.. plan.Items.Where(IsReady).Select(i => i.Update)]);
    }

    /// <summary>False when it never came to the steps.</summary>
    private async Task<bool> InstallAsync(MaintenancePlan plan, List<PendingUpdateItem> updates, IReadOnlyList<BrokerBatchStep> steps, Action<IReadOnlyList<BrokerStepResult>> alsoDone)
    {
        if (!Begin()) return false;
        var isReported = false;
        foreach (var update in updates) _doing[KeyOf(update)] = "Waiting";
        _shell.Say(updates.Count > 0 ? $"Preparing {Words.Count(updates.Count, "update")}…" : "Waiting for your permission…");
        Tell();
        try
        {
            var report = await _executor.ExecutePlanAsync(plan, step => Avalonia.Threading.Dispatcher.UIThread.Post(() => Show(step, updates)), Safeguards() with { AlsoDo = steps }, _running!.Token);
            if (report.SafetyBlockedReason is null)
            {
                alsoDone(report.AlsoDone);
                isReported = true;
            }

            LastResults = [.. report.Items.Where(i => i.Outcome is not ("Left for later" or "Deferred"))];
            if (report.SafetyBlockedReason is { } blocked)
            {
                LastSummary = blocked;
                _shell.Notify(blocked, ToastSeverity.Error);
                return isReported;
            }

            var unconfirmed = report.Items.Count(i => i.Outcome == "Succeeded" && !i.Verified);
            LastSummary = BuildBatchSummary(report, unconfirmed);
            if (report.SucceededCount > 0) LastSummary += await CleanUpAsync();
            await _shell.Rescan();
            _shell.NotifyAbout(LastSummary, SeverityOf(report, unconfirmed), Pages.UpdatesPages.Root);
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("Updates", "The person stopped the updates");
            _shell.Notify("The updates were stopped.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "The updates failed", ex);
            _shell.Notify($"The updates failed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            Finish();
        }

        return isReported;
    }

    /// <summary>Installs one update, also when it is held back, because the person asks for exactly this one.</summary>
    public async Task UpdateOneAsync(string key)
    {
        if (Find(key)?.Update is not { } update) return;
        _executor.LookAgainWhatIsOpen(update);
        if (update.IsBlockedByRunningProcess)
        {
            _shell.Notify($"{update.BlockingReason} Close it and try again.", ToastSeverity.Warning);
            return;
        }

        if (!await _shell.Confirm(await AskAsync([update])) || !Begin()) return;
        _doing[key] = "Updating";
        _shell.Say($"Updating {update.FriendlyName ?? update.Name}…");
        Tell();
        try
        {
            var result = await _executor.UpgradeSingleItemAsync(update, Safeguards(), _running!.Token);
            LastResults = [result, .. LastResults.Where(r => (r.Source, r.Id) != (result.Source, result.Id))];
            var (headline, message, severity) = DescribeResult(update, result);
            LastSummary = headline;
            if (result.Outcome == "Succeeded")
            {
                message += await CleanUpAsync();
                await _shell.Rescan();
            }

            _shell.Notify(message, severity);
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("Updates", "The person stopped the update");
            _shell.Notify($"The update of {update.FriendlyName ?? update.Name} was stopped.", ToastSeverity.Info);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "An update failed", ex);
            _shell.Notify($"The update of {update.FriendlyName ?? update.Name} failed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            Finish();
        }
    }

    /// <summary>An update that failed three times is held back. This tries it once more.</summary>
    public Task TryAgainAsync(string key)
    {
        if (Find(key)?.Update is not { } update) return Task.CompletedTask;
        _db.ClearUpdateFailures(update.Source, update.Id);
        RebuildPlan();
        return UpdateOneAsync(key);
    }

    /// <summary>All waiting updates of Windows itself, also those that this scan does not know.</summary>
    public Task InstallWindowsUpdatesAsync() => _shell.RunAsAdmin(BrokerActionId.WindowsUpdateInstall, null, "Install the waiting Windows updates");

    public Task UpdateLinuxPartAsync() => _shell.RunAsAdmin(BrokerActionId.WslUpdate, null, "Update the part of Windows that runs Linux");

    private bool Begin()
    {
        if (!_shell.TryBegin()) return false;
        _running = new CancellationTokenSource();
        return true;
    }

    private void Finish()
    {
        _running?.Dispose();
        _running = null;
        _doing.Clear();
        RebuildPlan(); // a third failure in a row moves an update out of the ready ones
        _shell.End();
    }

    private void Show(BatchProgressEvent step, List<PendingUpdateItem> updates)
    {
        if (updates.Find(u => u.Name == step.PackageName && u.Source == step.Source) is { } update)
        {
            _doing[KeyOf(update)] = step.State switch { "Starting" => "Updating", "Closing" => "Closing", "Succeeded" => "Done", "Failed" or "Skipped" => "Not updated", _ => "Waiting" };
        }

        if (step.Source == Platform.Execution.UpdateBatchRunner.AlsoDoSource) _shell.Say($"{step.PackageName}…");
        else if (step is { State: "Starting", CurrentIndex: > 0 }) _shell.Say($"Updating {step.CurrentIndex} of {step.TotalCount}, {step.PackageName}…");
        else if (step.State == "Closing") _shell.Say(step.Detail);
        Tell();
    }

    private async Task<string> CleanUpAsync() => _helpers.CleanUp is { } clean && CleanUpAfterwards ? $" {await clean(CancellationToken.None)}" : string.Empty;

    private static MaintenancePlanItem Choose(MaintenancePlanItem item, bool isChosen)
    {
        if (item.Disposition is not (PlanItemDisposition.WillUpdate or PlanItemDisposition.OptionalDriver) || (isChosen && item.Disposition == PlanItemDisposition.WillUpdate)) return item;
        return new MaintenancePlanItem
        {
            Order = item.Order, Update = item.Update,
            Disposition = isChosen ? PlanItemDisposition.WillUpdate : PlanItemDisposition.ExcludedByUser,
            Reason = isChosen ? "Chosen by the person" : "Not chosen this time"
        };
    }

    private UpdateSafeguards Safeguards() => new(RestorePointFirst, Scan?.RecoveryInfo.SystemRestoreEnabled, CloseOpenApps: CloseOpenApps, OpenToTest: OpenToTest, GoBackWhenBroken: GoBackWhenBroken);

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    public void Dispose()
    {
        _running?.Cancel();
        _running?.Dispose();
        _running = null;
    }
}
