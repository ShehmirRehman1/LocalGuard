using System.Xml.Linq;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Milestone4LongevityRollbackAndNotificationsTests
{
    [Fact]
    public void SchemaMigrator_UpgradesLegacyV1ToV3AndPersistsRollbackAndDriverBackups()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-m4-db-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var dbPath = Path.Combine(tempDir, "legacy-v1-to-v3.db");

        try
        {
            using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE scan_snapshots (
                        id TEXT PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        overall_status INTEGER NOT NULL,
                        app_count INTEGER NOT NULL,
                        finding_count INTEGER NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    CREATE TABLE audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        source TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        privilege_level TEXT NOT NULL,
                        result TEXT NOT NULL,
                        verification_status TEXT NOT NULL,
                        details TEXT NOT NULL
                    );
                    CREATE TABLE app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_utc TEXT NOT NULL
                    );
                    INSERT INTO app_settings (key, value, updated_utc)
                    VALUES ('legacy.pref', 'keep-me', '2026-01-01T00:00:00Z');
                    """;
                cmd.ExecuteNonQuery();
            }

            var db = new LocalGuardDb(dbPath);
            Assert.Equal(SchemaMigrator.CurrentSchemaVersion, db.GetSchemaVersion());
            Assert.Equal("keep-me", db.GetSetting("legacy.pref"));

            var insertedId = db.AppendRollbackRecord(new PackageRollbackRecord
            {
                Source = "WinGet",
                PackageId = "Git.Git",
                PackageName = "Git",
                PreviousVersion = "2.48.0",
                NewVersion = "2.49.0",
                Notes = "Pre-upgrade checkpoint"
            });
            Assert.True(insertedId > 0);

            var records = db.GetRecentRollbackRecords(10);
            Assert.Single(records);
            Assert.True(records[0].CanRollbackNow);

            db.MarkRollbackApplied(insertedId, "Reverted to 2.48.0");
            records = db.GetRecentRollbackRecords(10);
            Assert.True(records[0].RolledBack);
            Assert.False(records[0].CanRollbackNow);

            db.SaveDriverBackupRecord(new DriverBackupRecord
            {
                Id = "drivers-20261217",
                BackupPath = @"C:\ProgramData\LocalGuard\driver-backups\drivers-20261217",
                DriverCount = 42,
                Notes = "Exported 42 INF drivers"
            });
            var backups = db.GetDriverBackups(10);
            Assert.Single(backups);
            Assert.Equal(42, backups[0].DriverCount);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void BrokerValidation_ValidatesExportDriversBackupFailClosed()
    {
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ExportDriversBackup,
            TargetId = null
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ExportDriversBackup,
            TargetId = "drivers-20261217-120000"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ExportDriversBackup,
            TargetId = "../escape"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ExportDriversBackup,
            TargetId = "bad\\path"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ExportDriversBackup,
            TargetId = "slug; calc.exe"
        }).IsValid);

        var resolved = BrokerExecutor.ResolveDriverBackupDirectory("drivers-20261217-120000");
        Assert.Contains("driver-backups", resolved, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith("drivers-20261217-120000", resolved, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ChronologicalPipeline_PersistsRollbackRecordAndRollbackRecordAsyncReverts()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-m4-rb-{Guid.NewGuid():N}.db");
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-m4-rb-kev-{Guid.NewGuid():N}.json");
        try
        {
            var db = new LocalGuardDb(dbPath);
            db.Initialize();
            var advisories = new LocalAdvisoryService(kevPath);
            var stubAdapter = new RollbackStubAdapter();
            var registry = new PackageAdapterRegistry([stubAdapter], NullLocalGuardLogger.Instance);
            var broker = new NoOpBrokerClient();

            var orchestrator = new DeviceScanOrchestrator(
                new StubOsHardwareProvider(),
                new StubSecurityProvider(),
                new StubSoftwareProvider(stubAdapter),
                new StubUpdateProvider(),
                new StubDiagnosticsProvider(),
                new StubRecoveryProvider(),
                advisories,
                db);

            var engine = new ChronologicalPipelineEngine(orchestrator, broker, registry, db, NullLocalGuardLogger.Instance);
            var runResult = await engine.RunAsync(new PipelineOptions
            {
                DryRun = false,
                IncludeOnlineChecks = true,
                CreateRestorePointBeforeChanges = false,
                MinFreeSystemDriveGb = 1.0
            });

            Assert.True(runResult.SafetyGuardPassed);
            var records = db.GetRecentRollbackRecords(10);
            Assert.Single(records);
            Assert.Equal("1.0.0", records[0].PreviousVersion);
            Assert.Equal("1.1.0", records[0].NewVersion);
            Assert.False(records[0].RolledBack);

            var (ok, _) = await engine.RollbackRecordAsync(records[0]);
            Assert.True(ok);
            Assert.Equal("1.0.0", stubAdapter.CurrentVersion);

            var updated = db.GetRecentRollbackRecords(10);
            Assert.True(updated[0].RolledBack);
            Assert.False(updated[0].CanRollbackNow);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }

    [Fact]
    public void DiagnosticRuleEngine_DetectsUnsignedThirdPartyServicesAndIgnoresSigned()
    {
        var snapshot = new DeviceScanSnapshot
        {
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy }],
                ThirdPartyServices =
                [
                    new ServiceSecurityEntry { ServiceName = "SignedSvc", DisplayName = "Signed Helper", ImagePath = @"C:\Program Files\Signed\svc.exe", IsAuthenticodeSigned = true, Publisher = "Vendor Inc" },
                    new ServiceSecurityEntry { ServiceName = "UnsignedSvc", DisplayName = "Unsigned Agent", ImagePath = @"C:\Tools\unsigned.exe", IsAuthenticodeSigned = false, Publisher = "Unsigned" }
                ]
            }
        };

        var (_, findings) = DiagnosticRuleEngine.Evaluate(snapshot);
        var svcFinding = Assert.Single(findings, f => f.RuleId == "security.services.unsigned");
        Assert.Contains("Unsigned Agent", svcFinding.TechnicalDetails);
        Assert.DoesNotContain("Signed Helper", svcFinding.TechnicalDetails);
    }

    [Fact]
    public void LocalNotificationService_BuildSummaryRespectsHealthyAndActionableStates()
    {
        var healthy = new DeviceScanSnapshot
        {
            MachineName = "TEST-PC",
            OverallStatus = HealthStatus.Healthy
        };
        var (shouldNotifyHealthy, _, _) = LocalNotificationService.BuildNotificationSummary(healthy);
        Assert.False(shouldNotifyHealthy);

        var critical = new DeviceScanSnapshot
        {
            MachineName = "TEST-PC",
            OverallStatus = HealthStatus.Critical,
            Findings = [new DiagnosticFinding { Severity = FindingSeverity.Critical, Title = "SMBv1 Enabled" }],
            Updates = new UpdateSummary
            {
                PendingUpdates = [new PendingUpdateItem { Name = "Git", Id = "Git.Git", CurrentVersion = "2.48", AvailableVersion = "2.49", Source = "WinGet" }]
            }
        };

        var (shouldNotifyCrit, title, body) = LocalNotificationService.BuildNotificationSummary(critical);
        Assert.True(shouldNotifyCrit);
        Assert.Contains("Critical", title);
        Assert.Contains("1 pending update", body);
    }

    [Fact]
    public void LicenseAudit_DirectoryPackagesPropsContainsZeroGplDependencies()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var propsPath = Path.Combine(repoRoot, "Directory.Packages.props");
        Assert.True(File.Exists(propsPath), $"Could not find Directory.Packages.props at {propsPath}");

        var doc = XDocument.Load(propsPath);
        var packageIds = doc.Descendants("PackageVersion")
            .Select(x => x.Attribute("Include")?.Value ?? string.Empty)
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .ToList();

        var approvedRuntimePermissive = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Avalonia",
            "Avalonia.Desktop",
            "Avalonia.Fonts.Inter",
            "CommunityToolkit.Mvvm",
            "Irihi.Ursa",
            "Irihi.Ursa.Themes.Semi",
            "Lucide.Avalonia",
            "Microsoft.Data.Sqlite",
            "Microsoft.Extensions.DependencyInjection",
            "Semi.Avalonia",
            "Semi.Avalonia.DataGrid",
            "System.Management"
        };

        var approvedBuildAndTestTools = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "coverlet.collector",
            "Meziantou.Analyzer",
            "Microsoft.CodeAnalysis.BannedApiAnalyzers",
            "Microsoft.NET.Test.Sdk",
            "SonarAnalyzer.CSharp",
            "xunit",
            "xunit.runner.visualstudio"
        };

        Assert.NotEmpty(packageIds);
        foreach (var id in packageIds)
        {
            Assert.True(
                approvedRuntimePermissive.Contains(id) || approvedBuildAndTestTools.Contains(id),
                $"Unapproved package '{id}' in Directory.Packages.props.");
        }

        // Verify zero build-only / test-only / GPL tools ever ship as runtime refs in src/
        var srcProjects = Directory.GetFiles(Path.Combine(repoRoot, "src"), "*.csproj", SearchOption.AllDirectories);
        Assert.NotEmpty(srcProjects);
        foreach (var csproj in srcProjects)
        {
            var projDoc = XDocument.Load(csproj);
            foreach (var pr in projDoc.Descendants("PackageReference"))
            {
                var include = pr.Attribute("Include")?.Value ?? string.Empty;
                var privateAssets = pr.Attribute("PrivateAssets")?.Value ?? string.Empty;
                if (string.Equals(privateAssets, "all", StringComparison.OrdinalIgnoreCase)) continue;
                Assert.Contains(include, approvedRuntimePermissive);
            }
        }

        // Verify Directory.Build.props analyzer refs always remain PrivateAssets="all"
        var buildPropsPath = Path.Combine(repoRoot, "Directory.Build.props");
        if (File.Exists(buildPropsPath))
        {
            var buildPropsDoc = XDocument.Load(buildPropsPath);
            foreach (var pr in buildPropsDoc.Descendants("PackageReference"))
            {
                var include = pr.Attribute("Include")?.Value ?? string.Empty;
                var privateAssets = pr.Attribute("PrivateAssets")?.Value ?? string.Empty;
                Assert.True(
                    string.Equals(privateAssets, "all", StringComparison.OrdinalIgnoreCase),
                    $"PackageReference '{include}' in Directory.Build.props must declare PrivateAssets=\"all\".");
            }
        }
    }

    private sealed class RollbackStubAdapter : IPackageManagerAdapter
    {
        public string CurrentVersion { get; private set; } = "1.0.0";
        public string Id => "stubmgr";
        public string DisplayName => "StubMgr";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            Task.FromResult(new AdapterDiscoveryResult
            {
                AdapterId = Id,
                IsAvailable = true,
                Applications = [new InstalledApplication { Name = "StubTool", PackageId = "stub.tool", Version = CurrentVersion, Source = Id }]
            });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            CurrentVersion = item.AvailableVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = $"Upgraded to {CurrentVersion}" });
        }
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            CurrentVersion = targetVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = $"Rolled back to {CurrentVersion}" });
        }
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = $"Uninstalled {packageId}" });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class StubOsHardwareProvider : IOsAndHardwareProvider
    {
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken ct) =>
            Task.FromResult((
                new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Version = "25H2", Build = "26200.1000", LifecycleStatus = OsLifecycleStatus.Supported },
                new HardwareInfo
                {
                    Disks = [new DiskHealthInfo { Name = "Volume C:", MediaType = "NTFS", HealthStatusText = "Healthy", Status = HealthStatus.Healthy, TotalSizeGb = 500, FreeSpaceGb = 120 }]
                }));
    }

    private sealed class StubSecurityProvider : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken ct) =>
            Task.FromResult(new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy, PlainSummary = "OK" }]
            });
    }

    private sealed class StubSoftwareProvider(RollbackStubAdapter adapter) : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken ct) =>
            Task.FromResult(new SoftwareInventory
            {
                DetectedManagers = [adapter.Id],
                Applications = [new InstalledApplication { Name = "StubTool", PackageId = "stub.tool", Version = adapter.CurrentVersion, Source = adapter.Id }]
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
                    new PendingUpdateItem { Name = "StubTool", Id = "stub.tool", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", Source = "stubmgr" }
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

    private sealed class NoOpBrokerClient : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct) =>
            Task.FromResult(new BrokerResult { Succeeded = true, ExitCode = 0, Summary = "OK" });
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken ct) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true });
    }
}
