using System.Globalization;
using System.Security.Cryptography;
using LocalGuard.App;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The whole app behind the window, with a PC that is made up and a helper that only writes down what it was asked.</summary>
internal sealed class AppTestEnv : IDisposable
{
    private readonly string _tempDir;
    public List<(string Title, string Body)> Shown { get; } = [];
    public LocalGuardDb Db { get; }
    public StubOsHwProvider OsHw { get; } = new();
    public StubBrokerClient Broker { get; } = new();
    public RotatingFileLogger Logger { get; }
    public MainViewModel Main { get; }

    public AppTestEnv(bool withDamagedDatabase = false, HoleFeed? list = null)
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"lg-app-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        var database = Path.Combine(_tempDir, "localguard.db");
        if (withDamagedDatabase) File.WriteAllText(database, "this is not a database");
        Db = new LocalGuardDb(database);
        Db.SetUpdateWaitDays(0);
        Logger = new RotatingFileLogger(Path.Combine(_tempDir, "logs"));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var store = new HoleFeedStore(_tempDir, publicKeySpki: key.ExportSubjectPublicKeyInfo());
        if (list is not null) File.WriteAllBytes(store.FilePath, HoleFeedEnvelope.Pack(list, key));
        var advisories = new LocalAdvisoryService(_tempDir, feedStore: store);
        var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
        var orchestrator = new DeviceScanOrchestrator(
            OsHw,
            new StubSecurityProvider(),
            new StubSoftwareProvider(),
            new StubUpdateProvider(),
            new StubDiagnosticsProvider(),
            new StubRecoveryProvider(),
            advisories,
            Db,
            NullLocalGuardLogger.Instance);

        var pipeline = new ChronologicalPipelineEngine(orchestrator, Broker, registry, Db, NullLocalGuardLogger.Instance);
        var execution = new MaintenanceExecutionService(Broker, registry, Db);

        Main = new MainViewModel(
            orchestrator,
            Db,
            new OfflineLicenseService(Db),
            advisories,
            new SafeCacheCleaner(Db, () => [], NullLocalGuardLogger.Instance),
            new PathRepairService(Db, new FakeUserPath(), NullLocalGuardLogger.Instance),
            new LocalNotificationService(NullLocalGuardLogger.Instance, (title, body, _) =>
            {
                Shown.Add((title, body));
                return Task.FromResult((true, "Shown."));
            }),
            execution,
            registry,
            pipeline,
            Broker,
            Logger,
            $"LocalGuard.Test.Maint.{Guid.NewGuid():N}",
            networkTools: new NetworkTools { ReadTraffic = NetworkPagesTests.Traffic, FindNames = (_, _) => Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>(StringComparer.Ordinal)), ForgetWifi = _ => null });
        Main.Settings.ScansOnline = true;
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { /* Cleanup */ }
    }

    internal sealed class StubOsHwProvider : IOsAndHardwareProvider
    {
        public int CallCount { get; private set; }
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken ct)
        {
            CallCount++;
            return Task.FromResult((
                new OsInfo { Platform = "Windows", Edition = "Windows 11", Version = "24H2", Build = "26100", LifecycleStatus = OsLifecycleStatus.Supported },
                new HardwareInfo
                {
                    Disks = [new DiskHealthInfo { Name = @"C:\", IsLogicalVolume = true, TotalSizeGb = 256, FreeSpaceGb = 80, Status = HealthStatus.Healthy }]
                }));
        }
    }

    private sealed class StubSecurityProvider : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken ct) =>
            Task.FromResult(new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy, PlainSummary = "OK" }]
            });
    }

    private sealed class StubSoftwareProvider : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken ct) =>
            Task.FromResult(new SoftwareInventory
            {
                DetectedManagers = ["WinGet"],
                Applications = [new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.48.0", Source = "WinGet" }]
            });
    }

    private sealed class StubUpdateProvider : IUpdateProvider
    {
        public Task<UpdateSummary> CheckUpdatesAsync(bool includeOnlineChecks, IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new UpdateSummary
            {
                OnlineChecksPerformed = includeOnlineChecks,
                PendingUpdates =
                [
                    new PendingUpdateItem
                    {
                        Name = "Git",
                        Id = "Git.Git",
                        CurrentVersion = "2.48.0",
                        AvailableVersion = "2.49.0",
                        Source = "WinGet",
                        SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage
                    }
                ]
            });
    }

    private sealed class StubDiagnosticsProvider : IDiagnosticsProvider
    {
        public Task<DiagnosticsReport> CollectAsync(CancellationToken ct) => Task.FromResult(new DiagnosticsReport());
    }

    private sealed class StubRecoveryProvider : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken ct) => Task.FromResult(new RecoveryInfo { SystemRestoreEnabled = true });
    }

    internal sealed class StubBrokerClient : IBrokerClient
    {
        public List<BrokerRequest> SingleCalls { get; } = [];
        public List<BrokerBatchRequest> BatchCalls { get; } = [];
        public BrokerResult? NextSingleResult { get; set; }
        public Func<BrokerBatchRequest, BrokerBatchResult>? NextBatchResult { get; set; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct)
        {
            SingleCalls.Add(request);
            return Task.FromResult(NextSingleResult ?? new BrokerResult { Succeeded = true, ExitCode = 0, Summary = "OK" });
        }

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken ct)
        {
            BatchCalls.Add(request);
            return Task.FromResult(NextBatchResult?.Invoke(request) ?? new BrokerBatchResult { Succeeded = true });
        }
    }
}
