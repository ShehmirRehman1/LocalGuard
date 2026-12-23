using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What LocalGuard says when an update was not allowed, needs a restart, or could not be checked.</summary>
public sealed class UpdateOutcomeTests : IDisposable
{
    private const int WinGetRestartToFinish = unchecked((int)0x8A150109);
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-outcome-").FullName;
    private readonly LocalGuardDb _db;

    public UpdateOutcomeTests() => _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    [Fact]
    public async Task WhenWindowsPermissionIsRefused_TheUpdateIsStoppedAndSaysWhy()
    {
        var broker = new Broker(_ => new BrokerBatchResult { Cancelled = true, FailedCount = 2, FailureReason = BrokerClient.PermissionRefused });

        var item = await Update(broker, new Manager { Version = "1.0.0" });

        Assert.Equal("Cancelled", item.Outcome);
        Assert.Contains(BrokerClient.PermissionRefused, item.Details, StringComparison.Ordinal);
        Assert.Equal(0, Failures());
    }

    [Fact]
    public async Task WhenTheHelperCannotRun_TheUpdateSaysWhy()
    {
        var item = await Update(new Broker(_ => new BrokerBatchResult { FailedCount = 2, FailureReason = "The helper is missing." }), new Manager { Version = "1.0.0" });

        Assert.Equal("Failed", item.Outcome);
        Assert.Contains("The helper is missing.", item.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ASingleAdministratorStep_SaysWhyItDidNotRun()
    {
        var result = await new WindowsUpdateProbe().Run(new Broker(_ => new BrokerBatchResult { Cancelled = true, FailureReason = BrokerClient.PermissionRefused }));
        Assert.False(result.Succeeded);
        Assert.Contains(BrokerClient.PermissionRefused, result.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnUpdateThatFinishesAfterARestart_IsNoFailedAttempt()
    {
        var broker = new Broker(request => new BrokerBatchResult
        {
            Succeeded = true,
            StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true, ExitCode = WinGetRestartToFinish, Summary = "Done. Restart the PC to finish it." })]
        });

        var item = await Update(broker, new Manager { Version = "1.0.0" });

        Assert.Equal("Succeeded", item.Outcome);
        Assert.True(item.NeedsRestart);
        Assert.False(item.Verified);
        Assert.Contains("restart", item.Details, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("reported success, but", item.Details, StringComparison.Ordinal);
        Assert.Equal(0, Failures());
    }

    [Fact]
    public async Task WhenTheCheckAfterwardsBreaks_ItIsUnknownAndNotFailed()
    {
        var item = await Update(new Broker(Done), new Manager { Version = "1.1.0", CheckBreaks = true });

        Assert.True(item.Verified);
        Assert.DoesNotContain("did not pass", item.Details, StringComparison.Ordinal);
    }

    [Fact]
    public void TheSummaryNamesWhatNeedsARestart()
    {
        var report = new BatchExecutionReport { SucceededCount = 1, Items = [new BatchExecutionItem { Name = "Notes", Outcome = "Succeeded", NeedsRestart = true }] };
        Assert.Contains("1 to finish by restarting the PC (Notes)", UpdatesViewModel.BuildBatchSummary(report, 0), StringComparison.Ordinal);
    }

    private static BrokerBatchResult Done(BrokerBatchRequest request) => new()
    {
        Succeeded = true,
        StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true, Summary = "Done." })]
    };

    private Task<BatchExecutionItem> Update(IBrokerClient broker, Manager manager) =>
        new MaintenanceExecutionService(broker, new PackageAdapterRegistry([manager], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => 100)
            .UpgradeSingleItemAsync(new PendingUpdateItem { Name = "Notes", Id = "Maker.Notes", Source = manager.Id, CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", RequiresElevation = true, SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage });

    private int Failures() => _db.GetTrackedUpdates().Sum(t => t.Failures);

    private sealed class Broker(Func<BrokerBatchRequest, BrokerBatchResult> answer) : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) => Task.FromResult(answer(request));
    }

    private sealed class Manager() : BasePackageAdapter(NullLocalGuardLogger.Instance)
    {
        public string Version { get; init; } = string.Empty;
        public bool CheckBreaks { get; init; }
        public override string Id => "test-manager";
        public override string DisplayName => Id;
        public override AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, Applications = [new InstalledApplication { Name = "Notes", PackageId = "Maker.Notes", Version = Version, Source = Id }] });
        public override Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => CheckBreaks ? throw new IOException("busy") : Task.FromResult(true);
    }

    private sealed class WindowsUpdateProbe
    {
        public Task<AdapterExecutionResult> Run(IBrokerClient broker) => new WindowsUpdateAdapter(NullLocalGuardLogger.Instance)
            .UpgradeAsync(new PendingUpdateItem { Name = "KB1", Id = "11111111-2222-3333-4444-555555555555", Source = "WindowsUpdate" }, broker, null, CancellationToken.None);
    }
}
