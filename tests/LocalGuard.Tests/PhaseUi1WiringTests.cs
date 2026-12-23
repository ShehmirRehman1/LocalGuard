using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseUi1WiringTests
{
    [Fact]
    public async Task UpgradeSingleItemAsync_SucceedsAndAuditsForStandardUserAdapter()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ui1-single-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();

        try
        {
            var stubAdapter = new SingleUpgradeStubAdapter("pnpm", "pnpm Global");
            var registry = new PackageAdapterRegistry([stubAdapter], NullLocalGuardLogger.Instance);
            var broker = new NoOpBrokerClient();
            var exec = new MaintenanceExecutionService(broker, registry, db);

            var item = new PendingUpdateItem
            {
                Name = "TypeScript",
                Id = "typescript",
                CurrentVersion = "5.0.0",
                AvailableVersion = "5.1.0",
                Source = "pnpm",
                SuggestedBrokerAction = null
            };

            var res = await exec.UpgradeSingleItemAsync(item);

            Assert.Equal("Succeeded", res.Outcome);
            Assert.True(res.Verified);
            Assert.Equal(1, stubAdapter.UpgradeCalls);
            Assert.Equal(1, stubAdapter.VerifyCalls);

            var rollbacks = db.GetRecentRollbackRecords(10);
            Assert.Single(rollbacks);
            Assert.Equal("5.0.0", rollbacks[0].PreviousVersion);
            Assert.Equal("5.1.0", rollbacks[0].NewVersion);

            var audits = db.GetRecentAuditEvents(10);
            Assert.Contains(audits, a => a.Action == "Upgrade_pnpm" && a.VerificationStatus == "Verified");
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Fact]
    public void BrokerExecutor_RemoveAutoUpdateTask_IsValidated()
    {
        var (isValid, error) = BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.RemoveAutoUpdateTask
        });

        Assert.True(isValid, error);
    }

    [Fact]
    public void UpdatesViewModel_SkipAndUnskipVersion_RestoresPlanItem()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ui1-skip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();

        try
        {
            var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
            var exec = new MaintenanceExecutionService(new NoOpBrokerClient(), registry, db);
            using var vm = new UpdatesViewModel(
                exec,
                db,
                (_, _, _) => Task.FromResult(true),
                (_, _, _, _) => Task.FromResult(true),
                () => [],
                _ => { },
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                _ => { });

            var pending = new PendingUpdateItem
            {
                Name = "TypeScript",
                Id = "typescript",
                CurrentVersion = "5.0.0",
                AvailableVersion = "5.1.0",
                Source = "pnpm"
            };

            vm.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                Updates = new UpdateSummary
                {
                    OnlineChecksPerformed = true,
                    PendingUpdates = [pending]
                }
            });

            Assert.Single(vm.PlanItems);
            Assert.Equal(PlanItemDisposition.WillUpdate, vm.PlanItems[0].Disposition);

            vm.SkipThisVersionCommand.Execute(pending);
            Assert.Single(vm.SkippedVersions);
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, vm.PlanItems[0].Disposition);

            vm.UnskipVersionCommand.Execute(vm.SkippedVersions[0]);
            Assert.Empty(vm.SkippedVersions);
            Assert.Equal(PlanItemDisposition.WillUpdate, vm.PlanItems[0].Disposition);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Fact]
    public void PipelineViewModel_EcosystemFilterSelection_UpdatesSummaryAndOnlySources()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ui1-pipe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();

        try
        {
            var registry = new PackageAdapterRegistry(
            [
                new SingleUpgradeStubAdapter("npm", "npm Global"),
                new SingleUpgradeStubAdapter("pnpm", "pnpm Global"),
                new SingleUpgradeStubAdapter("uv", "uv Tools")
            ],
            NullLocalGuardLogger.Instance);

            var advisories = new LocalAdvisoryService(tempDir);
            var orchestrator = new DeviceScanOrchestrator(
                new EmptyOsHwProvider(),
                new EmptySecurityProvider(),
                new EmptySoftwareProvider(),
                new EmptyUpdateProvider(),
                new EmptyDiagnosticsProvider(),
                new EmptyRecoveryProvider(),
                advisories,
                db);
            var engine = new ChronologicalPipelineEngine(orchestrator, new NoOpBrokerClient(), registry, db, NullLocalGuardLogger.Instance);

            using var vm = new PipelineViewModel(
                engine,
                registry,
                MaintenanceProfile.Balanced,
                () => false,
                () => 30,
                () => [],
                (_, _, _, _) => Task.FromResult(false),
                () => true,
                () => { },
                (_, _) => { },
                _ => { },
                () => { },
                _ => { });

            Assert.Equal(3, vm.EcosystemFilters.Count);
            Assert.Empty(vm.BuildSelectedSourcesFilter());

            vm.EcosystemFilters[0].IsSelected = true;
            vm.EcosystemFilters[1].IsSelected = true;
            Assert.Equal(2, vm.BuildSelectedSourcesFilter().Count);
            Assert.Contains("2 ecosystem filter(s) active", vm.SelectedEcosystemSummaryText);

            vm.ClearEcosystemFilterCommand.Execute(null);
            Assert.Empty(vm.BuildSelectedSourcesFilter());
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Fact]
    public void ApplicationsViewModel_AdapterStatuses_ReflectsAllAdaptersAndUpdatesOnSnapshot()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ui1-apps-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();

        try
        {
            var registry = new PackageAdapterRegistry(
            [
                new SingleUpgradeStubAdapter("npm", "npm Global"),
                new SingleUpgradeStubAdapter("pnpm", "pnpm Global")
            ],
            NullLocalGuardLogger.Instance);
            var exec = new MaintenanceExecutionService(new NoOpBrokerClient(), registry, db);

            var vm = new ApplicationsViewModel(
                registry,
                (_, _, _) => Task.CompletedTask,
                exec,
                db,
                (_, _, _, _) => Task.FromResult(false),
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                () => { });

            Assert.Equal(2, vm.AdapterStatuses.Count);

            vm.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                SoftwareInventory = new SoftwareInventory
                {
                    DetectedManagers = ["npm"]
                },
                AdapterDiagnostics =
                [
                    new AdapterHealthRecord
                    {
                        AdapterId = "npm",
                        Phase = "Discover",
                        Succeeded = true,
                        ItemCount = 4,
                        DurationMs = 120
                    }
                ]
            });

            var npmRow = Assert.Single(vm.AdapterStatuses, a => a.DisplayName.StartsWith("npm", StringComparison.Ordinal));
            var pnpmRow = Assert.Single(vm.AdapterStatuses, a => a.DisplayName.StartsWith("pnpm", StringComparison.Ordinal));
            Assert.True(npmRow.IsInstalled);
            Assert.StartsWith("4 items", npmRow.SummarySubtitle);
            Assert.StartsWith("Can ", npmRow.CapabilitiesText);
            Assert.Equal("Active", npmRow.StatusText);
            Assert.False(pnpmRow.IsInstalled);
            Assert.Equal("Not Installed", pnpmRow.StatusText);
            Assert.Contains("1 of 2 package managers active", vm.AdapterCoverageSummaryText);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Theory]
    [InlineData("pip", "black", true)]
    [InlineData("pipx", "ruff", true)]
    [InlineData("uv", "httpie", true)]
    [InlineData("dotnet-tool", "dotnet-ef", true)]
    [InlineData("cargo", "ripgrep", true)]
    [InlineData("Homebrew", "homebrew/cask/git", true)]
    [InlineData("pip", "--index-url=https://evil.test", false)]
    [InlineData("uv", "../evil", false)]
    [InlineData("cargo", "bad pkg", false)]
    [InlineData("Homebrew", "tap/formula.rb", false)]
    public void RecoveryViewModel_And_ManifestService_ValidateExpandedAutoInstallEcosystems(
        string source,
        string packageId,
        bool expected)
    {
        Assert.True(WorkstationManifestService.SupportsAutoInstall(source));
        Assert.Equal(expected, RecoveryViewModel.IsSafeManifestPackageId(source, packageId));
    }

    private sealed class SingleUpgradeStubAdapter(string id, string displayName) : IPackageManagerAdapter
    {
        private readonly List<InstalledApplication> _installed = [];
        public int UpgradeCalls { get; private set; }
        public int VerifyCalls { get; private set; }
        public string Id => id;
        public string DisplayName => displayName;
        public AdapterCapabilities Capabilities =>
            AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, Applications = [.. _installed] });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            UpgradeCalls++;
            _installed.Add(new InstalledApplication { Name = item.Name, PackageId = item.Id, Version = item.AvailableVersion, Source = Id });
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Updated cleanly" });
        }
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
        {
            VerifyCalls++;
            return Task.FromResult(true);
        }
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false, ExitCode = 1 });
    }

    private sealed class NoOpBrokerClient : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct) =>
            Task.FromResult(new BrokerResult { Succeeded = true });
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken ct) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true });
    }

    private sealed class EmptyOsHwProvider : IOsAndHardwareProvider
    {
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken ct) =>
            Task.FromResult((new OsInfo(), new HardwareInfo()));
    }

    private sealed class EmptySecurityProvider : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken ct) => Task.FromResult(new SecurityPosture());
    }

    private sealed class EmptySoftwareProvider : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken ct) => Task.FromResult(new SoftwareInventory());
    }

    private sealed class EmptyUpdateProvider : IUpdateProvider
    {
        public Task<UpdateSummary> CheckUpdatesAsync(bool includeOnlineChecks, IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new UpdateSummary());
    }

    private sealed class EmptyDiagnosticsProvider : IDiagnosticsProvider
    {
        public Task<DiagnosticsReport> CollectAsync(CancellationToken ct) => Task.FromResult(new DiagnosticsReport());
    }

    private sealed class EmptyRecoveryProvider : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken ct) => Task.FromResult(new RecoveryInfo());
    }
}
