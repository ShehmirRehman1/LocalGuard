using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Pipeline;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// Guards the promises the UI makes about updates: only selected items change, results are checked against the
/// installed version, safeguards run on every path, and cancellation never loses what was already applied.
/// </summary>
public sealed class UpdateExecutionTrustTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-exec-trust-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;

    public UpdateExecutionTrustTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        _db.SetUpdateWaitDays(0);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch { /* Cleanup */ }
    }

    [Fact]
    public async Task ExecutePlan_ManagerReportsSuccessButVersionUnchanged_IsNotVerified()
    {
        var adapter = new FakeAdapter { ApplyUpgrades = false };
        adapter.Installed["alpha"] = "1.0.0";

        var report = await Service(new FakeBroker(), adapter).ExecutePlanAsync(Plan(User("alpha")), ct: TestContext.Current.CancellationToken);

        var item = Assert.Single(report.Items);
        Assert.False(item.Verified);
        Assert.Contains("1.0.0", item.Details, StringComparison.Ordinal);
        Assert.Equal("Unverified", LastAudit().VerificationStatus);
        Assert.Empty(_db.GetRecentRollbackRecords(10));
    }

    [Fact]
    public async Task ExecutePlan_TargetVersionInstalled_IsVerifiedAndRecordsRollback()
    {
        var adapter = new FakeAdapter();
        adapter.Installed["alpha"] = "1.0.0";

        var report = await Service(new FakeBroker(), adapter).ExecutePlanAsync(Plan(User("alpha")), ct: TestContext.Current.CancellationToken);

        Assert.True(Assert.Single(report.Items).Verified);
        Assert.Equal("Verified", LastAudit().VerificationStatus);
        Assert.Equal("1.0.0", Assert.Single(_db.GetRecentRollbackRecords(10)).PreviousVersion);
    }

    [Fact]
    public async Task ExecutePlan_InstalledVersionCannotBeRead_IsNotVerified()
    {
        var report = await Service(new FakeBroker(), new FakeAdapter { ApplyUpgrades = false }).ExecutePlanAsync(Plan(User("alpha")), ct: TestContext.Current.CancellationToken);

        Assert.False(Assert.Single(report.Items).Verified);
        Assert.Equal("Unverified", LastAudit().VerificationStatus);
    }

    /// <summary>Seen live: WinGet replaced itself in the middle, and the next app could not be updated because WinGet could not be started.</summary>
    [Fact]
    public async Task ExecutePlan_WinGetItself_IsUpdatedLast()
    {
        var broker = new FakeBroker();

        await Service(broker, new FakeAdapter()).ExecutePlanAsync(Plan(Elevated("Microsoft.AppInstaller"), Elevated("alpha"), Elevated("beta")), ct: TestContext.Current.CancellationToken);

        Assert.Equal(["alpha", "beta", "Microsoft.AppInstaller"], broker.Steps.Select(s => s.TargetId).OfType<string>());
    }

    /// <summary>Seen live: a runtime was already updated as a part of another app, and was then called a failed update.</summary>
    [Theory]
    [InlineData("2.0.0", nameof(UpdateOutcome.Succeeded))]
    [InlineData("1.0.0", nameof(UpdateOutcome.Failed))]
    public async Task ExecutePlan_NothingLeftToUpdate_IsJudgedByWhatIsInstalled(string installed, string expected)
    {
        var adapter = new FakeAdapter();
        adapter.Installed["alpha"] = installed;
        var broker = new FakeBroker { ExitCode = unchecked((int)0x8A15002B) };

        var report = await Service(broker, adapter).ExecutePlanAsync(Plan(Elevated("alpha")), ct: TestContext.Current.CancellationToken);

        var item = Assert.Single(report.Items);
        Assert.Equal(expected == nameof(UpdateOutcome.Succeeded), item.Verified);
        Assert.Equal(expected == nameof(UpdateOutcome.Succeeded) ? 0 : 1, _db.GetTrackedUpdates().Sum(t => t.Failures));
    }

    [Fact]
    public async Task ExecutePlan_ElevatedUpdate_CreatesRestorePointBeforeAnyUpdate()
    {
        if (!OperatingSystem.IsWindows()) return;
        var broker = new FakeBroker();

        var report = await Service(broker, new FakeAdapter()).ExecutePlanAsync(Plan(Elevated("alpha")), ct: TestContext.Current.CancellationToken);

        Assert.Equal([BrokerActionId.CreateRestorePoint, BrokerActionId.WingetUpgradePackage], broker.Steps.Select(s => s.Action));
        Assert.Equal(1, broker.BatchCalls);
        Assert.Single(report.Items);
    }

    [Fact]
    public async Task ExecutePlan_StandardUserUpdatesOnly_NeverAsksForAdmin()
    {
        var broker = new FakeBroker();
        await Service(broker, new FakeAdapter()).ExecutePlanAsync(Plan(User("alpha")), ct: TestContext.Current.CancellationToken);
        Assert.Equal(0, broker.BatchCalls);
    }

    [Fact]
    public async Task ExecutePlan_LowSystemDriveSpace_BlocksEveryUpdate()
    {
        var broker = new FakeBroker();
        var adapter = new FakeAdapter();

        var report = await Service(broker, adapter, freeGb: 0.4).ExecutePlanAsync(Plan(Elevated("alpha"), User("beta")), ct: TestContext.Current.CancellationToken);

        Assert.False(string.IsNullOrWhiteSpace(report.SafetyBlockedReason));
        Assert.Equal(0, broker.BatchCalls);
        Assert.Empty(adapter.Upgraded);
        Assert.Equal("BlockedBySafetyGuard", LastAudit().VerificationStatus);
    }

    [Fact]
    public async Task ExecutePlan_BrokerOutputLines_AreNotReportedAsFailures()
    {
        var events = new List<BatchProgressEvent>();
        await Service(new FakeBroker { EmitOutputLines = true }, new FakeAdapter()).ExecutePlanAsync(Plan(Elevated("alpha")), events.Add, ct: TestContext.Current.CancellationToken);
        Assert.DoesNotContain(events, e => e.State == "Failed");
    }

    [Fact]
    public async Task ExecutePlan_CancelledDuringSecondUpdate_KeepsFirstResultAndRollback()
    {
        using var cts = new CancellationTokenSource();
        var adapter = new FakeAdapter { OnUpgrade = id => { if (id == "beta") cts.Cancel(); } };
        adapter.Installed["alpha"] = "1.0.0";
        adapter.Installed["beta"] = "1.0.0";

        var report = await Service(new FakeBroker(), adapter).ExecutePlanAsync(Plan(User("alpha"), User("beta"), User("gamma")), ct: cts.Token);

        Assert.Equal(["Succeeded", "Cancelled", "Cancelled"], report.Items.Select(i => i.Outcome));
        Assert.True(report.Items[0].Verified);
        Assert.Equal("alpha", Assert.Single(_db.GetRecentRollbackRecords(10)).PackageId);
        Assert.Equal("Cancelled", LastAudit().VerificationStatus);
    }

    [Fact]
    public async Task ExecutePlan_AdminSessionThrowsAfterFinishingAStep_KeepsThatStep()
    {
        var adapter = new FakeAdapter();
        adapter.Installed["alpha"] = "1.1.0";
        var broker = new FakeBroker { CancelAfterTarget = "alpha" };

        var report = await Service(broker, adapter).ExecutePlanAsync(Plan(Elevated("alpha"), Elevated("beta")), ct: TestContext.Current.CancellationToken);

        Assert.Equal(["Succeeded", "Cancelled"], report.Items.Select(i => i.Outcome));
        Assert.Equal("alpha", Assert.Single(_db.GetRecentRollbackRecords(10)).PackageId);
    }

    [Fact]
    public async Task UpgradeSingle_VersionUnchanged_IsNotVerified()
    {
        var adapter = new FakeAdapter { ApplyUpgrades = false };
        adapter.Installed["alpha"] = "1.0.0";
        var res = await Service(new FakeBroker(), adapter).UpgradeSingleItemAsync(User("alpha"), ct: TestContext.Current.CancellationToken);
        Assert.Equal("Succeeded", res.Outcome);
        Assert.False(res.Verified);
        Assert.Equal("Unverified", LastAudit().VerificationStatus);
    }

    [Fact]
    public async Task Pipeline_CancelledDuringSecondUpdate_StillRecordsRollbackAndAudit()
    {
        using var cts = new CancellationTokenSource();
        var adapter = new FakeAdapter { OnUpgrade = id => { if (id == "beta") cts.Cancel(); } };
        adapter.Installed["alpha"] = "1.0.0";
        adapter.Installed["beta"] = "1.0.0";

        var res = await Pipeline(new FakeBroker(), adapter, User("alpha"), User("beta"))
            .RunAsync(new PipelineOptions { IncludeOnlineChecks = true }, cancellationToken: cts.Token);

        Assert.True(res.Cancelled);
        Assert.Equal("alpha", Assert.Single(_db.GetRecentRollbackRecords(10)).PackageId);
        Assert.Contains(_db.GetRecentAuditEvents(20), a => a is { Action: "ChronologicalPipelineRun", VerificationStatus: "Cancelled" });
    }

    [Fact]
    public async Task Pipeline_FailedUpdate_AuditIsNotVerified()
    {
        var adapter = new FakeAdapter { FailUpgrades = true };
        adapter.Installed["alpha"] = "1.0.0";
        await Pipeline(new FakeBroker(), adapter, User("alpha")).RunAsync(new PipelineOptions { IncludeOnlineChecks = true }, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Contains(_db.GetRecentAuditEvents(20), a => a is { Action: "ChronologicalPipelineRun", VerificationStatus: "PartialFailure" });
    }

    [Fact]
    public async Task Pipeline_VersionUnchanged_AuditIsUnverified()
    {
        var adapter = new FakeAdapter { ApplyUpgrades = false };
        adapter.Installed["alpha"] = "1.0.0";
        var res = await Pipeline(new FakeBroker(), adapter, User("alpha")).RunAsync(new PipelineOptions { IncludeOnlineChecks = true }, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(Assert.Single(res.VerificationItems).VersionVerified);
        Assert.Contains(_db.GetRecentAuditEvents(20), a => a is { Action: "ChronologicalPipelineRun", VerificationStatus: "Unverified" });
    }

    [Fact]
    public void UpdatesViewModel_UncheckedUpdate_StaysUncheckedAfterSearchIsCleared()
    {
        using var vm = ViewModel(new FakeBroker(), new FakeAdapter());
        vm.UpdateFromSnapshot(Snapshot(User("alpha"), User("beta")));
        vm.FilteredPlanRows.Single(r => r.Update.Id == "alpha").IsSelected = false;

        vm.UpdateSearchQuery = "beta";
        vm.UpdateSearchQuery = string.Empty;

        Assert.False(vm.FilteredPlanRows.Single(r => r.Update.Id == "alpha").IsSelected);
        Assert.True(vm.FilteredPlanRows.Single(r => r.Update.Id == "beta").IsSelected);
    }

    [Fact]
    public async Task UpdatesViewModel_SearchWithNoMatches_DoesNotUpdateHiddenItems()
    {
        var adapter = new FakeAdapter();
        using var vm = ViewModel(new FakeBroker(), adapter);
        vm.UpdateFromSnapshot(Snapshot(User("alpha")));
        vm.UpdateSearchQuery = "no-such-package";

        await vm.ApplyUpdatePlanCommand.ExecuteAsync(null);

        Assert.Empty(adapter.Upgraded);
    }

    [Fact]
    public async Task Pipeline_BrandNewVersion_IsLeftAloneUntilItIsOldEnough()
    {
        _db.SetUpdateWaitDays(3);
        var adapter = new FakeAdapter();
        adapter.Installed["alpha"] = "1.0.0";
        adapter.Installed["beta"] = "1.0.0";
        var older = User("beta");
        older.ReleasedUtc = DateTimeOffset.UtcNow.AddDays(-10);

        await Pipeline(new FakeBroker(), adapter, User("alpha"), older).RunAsync(new PipelineOptions { DryRun = false, IncludeOnlineChecks = true }, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(["beta"], adapter.Upgraded);
    }

    [Fact]
    public async Task WindowsUpdate_SingleUpdate_TargetsOnlyThatUpdate()
    {
        const string id = "11111111-2222-3333-4444-555555555555";
        var broker = new FakeBroker();
        await new WindowsUpdateAdapter(NullLocalGuardLogger.Instance).UpgradeAsync(
            new PendingUpdateItem { Name = "KB1", Id = id, Source = "WindowsUpdate" }, broker, null, CancellationToken.None);
        Assert.Equal(id, Assert.Single(broker.Steps).TargetId);
    }

    [Theory]
    [InlineData("11111111-2222-3333-4444-555555555555", true)]
    [InlineData(null, true)]
    [InlineData("WU-1", false)]
    [InlineData("' or 1=1 or UpdateID='", false)]
    public void Broker_WindowsUpdateTarget_MustBeAnUpdateGuid(string? target, bool expected)
    {
        var (ok, _) = BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WindowsUpdateInstall, TargetId = target });
        Assert.Equal(expected, ok);
    }

    private MaintenanceExecutionService Service(IBrokerClient broker, FakeAdapter adapter, double freeGb = 100) =>
        new(broker, new PackageAdapterRegistry([adapter], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => freeGb);

    private UpdatesViewModel ViewModel(IBrokerClient broker, FakeAdapter adapter) => new(
        Service(broker, adapter), _db,
        (_, _, _) => Task.FromResult(true), (_, _, _, _) => Task.FromResult(true),
        () => [], _ => { }, () => true, () => { }, () => Task.CompletedTask, _ => { }, _ => { });

    private ChronologicalPipelineEngine Pipeline(IBrokerClient broker, FakeAdapter adapter, params PendingUpdateItem[] updates)
    {
        var fakes = new FakeProviders(adapter, updates);
        var orchestrator = new DeviceScanOrchestrator(
            fakes, fakes, fakes, fakes, fakes, fakes,
            new LocalAdvisoryService(_dir), _db);
        return new ChronologicalPipelineEngine(orchestrator, broker, new PackageAdapterRegistry([adapter], NullLocalGuardLogger.Instance), _db);
    }

    private AuditRecord LastAudit() => _db.GetRecentAuditEvents(1)[0];

    private static PendingUpdateItem User(string id) =>
        new() { Name = id, Id = id, Source = FakeAdapter.AdapterId, CurrentVersion = "1.0.0", AvailableVersion = "1.1.0" };

    private static PendingUpdateItem Elevated(string id)
    {
        var item = User(id);
        item.RequiresElevation = true;
        item.SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage;
        return item;
    }

    private static MaintenancePlan Plan(params PendingUpdateItem[] updates) => new()
    {
        Items = updates.Select((u, i) => new MaintenancePlanItem { Order = i + 1, Update = u, Disposition = PlanItemDisposition.WillUpdate }).ToList()
    };

    private static DeviceScanSnapshot Snapshot(params PendingUpdateItem[] updates) =>
        new() { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [.. updates] } };

    private sealed class FakeBroker : IBrokerClient
    {
        public int BatchCalls { get; private set; }
        public List<BrokerBatchStep> Steps { get; } = [];
        public bool EmitOutputLines { get; init; }
        public string? CancelAfterTarget { get; init; }
        public int ExitCode { get; init; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerResult { Succeeded = true });

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            BatchCalls++;
            var result = new BrokerBatchResult { Succeeded = true };
            foreach (var step in request.Steps)
            {
                Steps.Add(step);
                onStreamEvent?.Invoke(new BrokerStreamEvent { StepId = step.StepId, EventType = "StepStarted", Message = "Starting" });
                if (EmitOutputLines) onStreamEvent?.Invoke(new BrokerStreamEvent { StepId = step.StepId, EventType = "OutputLine", Message = "Downloading" });
                onStreamEvent?.Invoke(new BrokerStreamEvent { StepId = step.StepId, EventType = "StepCompleted", Succeeded = ExitCode == 0, Message = "Done" });
                result.StepResults.Add(new BrokerStepResult { StepId = step.StepId, Succeeded = ExitCode == 0, ExitCode = ExitCode, Summary = "Done" });
                if (step.TargetId is not null && step.TargetId == CancelAfterTarget) throw new OperationCanceledException();
            }
            return Task.FromResult(result);
        }
    }

    private sealed class FakeAdapter : IPackageManagerAdapter
    {
        public const string AdapterId = "fake-manager";
        public Dictionary<string, string> Installed { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Upgraded { get; } = [];
        public bool ApplyUpgrades { get; init; } = true;
        public bool FailUpgrades { get; init; }
        public Action<string>? OnUpgrade { get; init; }

        public string Id => AdapterId;
        public string DisplayName => "Fake Manager";
        public AdapterCapabilities Capabilities =>
            AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);

        public List<InstalledApplication> Applications() =>
            Installed.Select(kv => new InstalledApplication { Name = kv.Key, PackageId = kv.Key, Version = kv.Value, Source = AdapterId }).ToList();

        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, Applications = Applications() });

        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });

        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            OnUpgrade?.Invoke(item.Id);
            ct.ThrowIfCancellationRequested();
            Upgraded.Add(item.Id);
            if (FailUpgrades) return Task.FromResult(new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = "Failed" });
            if (ApplyUpgrades) Installed[item.Id] = item.AvailableVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Updated" });
        }

        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class FakeProviders(FakeAdapter adapter, PendingUpdateItem[] updates) :
        IOsAndHardwareProvider, ISecurityPostureProvider, ISoftwareInventoryProvider, IUpdateProvider, IDiagnosticsProvider, IRecoveryProvider
    {
        Task<(OsInfo Os, HardwareInfo Hardware)> IOsAndHardwareProvider.CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult((new OsInfo { Platform = "Windows" }, new HardwareInfo()));
        Task<SecurityPosture> ISecurityPostureProvider.CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new SecurityPosture());
        Task<SoftwareInventory> ISoftwareInventoryProvider.CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new SoftwareInventory { Applications = adapter.Applications() });
        Task<UpdateSummary> IUpdateProvider.CheckUpdatesAsync(bool includeOnlineChecks, IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken cancellationToken) =>
            Task.FromResult(new UpdateSummary { OnlineChecksPerformed = includeOnlineChecks, PendingUpdates = [.. updates] });
        Task<DiagnosticsReport> IDiagnosticsProvider.CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new DiagnosticsReport());
        Task<RecoveryInfo> IRecoveryProvider.CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new RecoveryInfo());
    }
}
