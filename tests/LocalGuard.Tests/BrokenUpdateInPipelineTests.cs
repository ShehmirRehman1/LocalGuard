using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Seen live: the full run noticed a damaged app after its update, but neither said so nor put the old version back.</summary>
public sealed class BrokenUpdateInPipelineTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-broken-").FullName;
    private readonly string _program;
    private readonly LocalGuardDb _db;
    private string _version = "1.0";

    public BrokenUpdateInPipelineTests()
    {
        _program = Path.Combine(Directory.CreateDirectory(Path.Combine(_dir, "Acme")).FullName, "acme.exe");
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        _db.SetUpdateWaitDays(0);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    [Theory]
    [InlineData(false, true, "1.0", "put version 1.0 back")]
    [InlineData(true, true, "2.0", "You can put version 1.0 back")] // nobody is there to answer Windows
    [InlineData(false, false, "2.0", "You can put version 1.0 back")] // switched off by the user
    public async Task A_broken_app_is_named_and_goes_back_when_someone_is_there(bool unattended, bool goBack, string versionAfterwards, string says)
    {
        if (!OperatingSystem.IsWindows()) return;
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), _program);
        _db.SetGoBackWhenBroken(goBack);
        var manager = new Manager(this);
        var orchestrator = new DeviceScanOrchestrator(new Hardware(), new Security(), new Software(this), new Updates(), new Diagnostics(), new Recovery(), new LocalAdvisoryService(Path.Combine(_dir, "kev.json")), _db);
        var engine = new ChronologicalPipelineEngine(orchestrator, new Helper(this), new PackageAdapterRegistry([manager], NullLocalGuardLogger.Instance), _db, NullLocalGuardLogger.Instance);
        var said = new List<PipelineLogEntry>();

        var result = await engine.RunAsync(new PipelineOptions { CreateRestorePointBeforeChanges = false, MinFreeSystemDriveGb = 1, Unattended = unattended }, onLog: said.Add, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(versionAfterwards, _version);
        Assert.Contains(says, Assert.Single(result.VerificationItems).Details, StringComparison.Ordinal);
        Assert.Contains(said, e => e.Level == "Error" && e.Message.Contains("acme.exe is damaged", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(500, false)]
    public async Task Unknown_free_space_is_a_warning_and_the_log_speaks_plainly(double driveGb, bool warns)
    {
        if (!OperatingSystem.IsWindows()) return;
        var orchestrator = new DeviceScanOrchestrator(new Hardware(driveGb), new Security(), new Software(this), new Updates(), new Diagnostics(), new Recovery(), new LocalAdvisoryService(Path.Combine(_dir, "kev.json")), _db);
        var engine = new ChronologicalPipelineEngine(orchestrator, new Helper(this), new PackageAdapterRegistry([new Manager(this)], NullLocalGuardLogger.Instance), _db, NullLocalGuardLogger.Instance);
        var said = new List<string>();

        var result = await engine.RunAsync(new PipelineOptions { DryRun = true }, onStageChanged: s => said.Add(s.Summary), onLog: e => said.Add(e.Message), cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(result.SafetyGuardPassed);
        Assert.Equal(warns, result.SafetyWarnings.Exists(w => w.Contains("could not be read", StringComparison.Ordinal)));
        foreach (var word in new[] { "correlat", "posture", "defer", "execut", "smoke", "pipeline", " ms.", "OS=", "approved", "discover" }) Assert.DoesNotContain(said, s => s.Contains(word, StringComparison.OrdinalIgnoreCase));
    }

    private void Update()
    {
        _version = "2.0";
        File.WriteAllText(_program, "cut off");
    }

    private sealed class Helper(BrokenUpdateInPipelineTests test) : IBrokerClient
    {
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            test.Update();
            return Task.FromResult(new BrokerBatchResult { Succeeded = true, StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true })] });
        }
    }

    private sealed class Manager(BrokenUpdateInPipelineTests test) : BasePackageAdapter(NullLocalGuardLogger.Instance)
    {
        public override string Id => "stubmgr";
        public override string DisplayName => "Stub";
        public override AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        protected override string CliCommandName => "none";
        public override bool IsSupportedOnCurrentOs() => true;
        public override Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, Applications = [Installed(test._version)] });

        public override Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            test._version = targetVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Done." });
        }
    }

    private static InstalledApplication Installed(string version) => new() { Name = "Acme", PackageId = "acme", Version = version, Source = "stubmgr" };

    private sealed class Software(BrokenUpdateInPipelineTests test) : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new SoftwareInventory
        {
            Applications = [Installed(test._version), new InstalledApplication { Name = "Acme", Version = test._version, Source = "WindowsRegistry", InstallLocation = Path.GetDirectoryName(test._program) }]
        });
    }

    private sealed class Updates : IUpdateProvider
    {
        public Task<UpdateSummary> CheckUpdatesAsync(bool includeOnlineChecks, IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken cancellationToken) => Task.FromResult(new UpdateSummary
        {
            PendingUpdates = [new PendingUpdateItem { Name = "Acme", Id = "acme", CurrentVersion = "1.0", AvailableVersion = "2.0", Source = "stubmgr", RequiresElevation = true, SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage }]
        });
    }

    private sealed class Hardware(double driveGb = 500) : IOsAndHardwareProvider
    {
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken) => Task.FromResult((new OsInfo { Platform = "Windows" }, new HardwareInfo { Disks = [new DiskHealthInfo { Name = "Volume C:", IsLogicalVolume = true, TotalSizeGb = driveGb, FreeSpaceGb = driveGb > 0 ? 120 : 0 }] }));
    }

    private sealed class Security : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new SecurityPosture());
    }

    private sealed class Diagnostics : IDiagnosticsProvider
    {
        public Task<DiagnosticsReport> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new DiagnosticsReport());
    }

    private sealed class Recovery : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(new RecoveryInfo());
    }
}
