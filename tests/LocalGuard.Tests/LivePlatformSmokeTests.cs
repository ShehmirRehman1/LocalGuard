using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

public sealed class LivePlatformSmokeTests
{
    [Fact]
    [Trait("Category", "Integration")]
    [Trait("Category", "LiveMachine")]
    public async Task LiveDeviceScan_OfflineMode_CompletesCleanlyWithMaximizedDiscovery()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-live-{Guid.NewGuid():N}.db");
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-live-kev-{Guid.NewGuid():N}.json");
        try
        {
            var db = new LocalGuardDb(dbPath);
            db.Initialize();
            var advisories = new LocalAdvisoryService(kevPath);
            var (osHw, sec, soft, upd, diag, rec, _, _) = PlatformServiceFactory.CreateProviders(db, NullLocalGuardLogger.Instance);
            var orchestrator = new DeviceScanOrchestrator(osHw, sec, soft, upd, diag, rec, advisories, db, NullLocalGuardLogger.Instance);

            var (snapshot, _) = await orchestrator.RunScanAsync(includeOnlineChecks: false, cancellationToken: TestContext.Current.CancellationToken);

            Assert.False(string.IsNullOrWhiteSpace(snapshot.OsInfo.Platform));
            Assert.NotEqual(OsLifecycleStatus.Unknown, snapshot.OsInfo.LifecycleStatus);
            Assert.NotEmpty(snapshot.SecurityPosture.Checks);
            Assert.NotEmpty(snapshot.HardwareInfo.Disks);
            Assert.NotEmpty(snapshot.HardwareInfo.NetworkAdapters);
            Assert.NotEmpty(snapshot.HardwareInfo.Gpus);
            Assert.NotEmpty(snapshot.SoftwareInventory.Applications);
            Assert.NotEmpty(snapshot.AdapterDiagnostics);
            Assert.NotNull(snapshot.RecoveryInfo);
            Assert.False(snapshot.Updates.OnlineChecksPerformed);

            // A check of the catalog that nobody runs any more would show up here
            Assert.True(snapshot.Coverage.Checks.Count >= LocalGuard.Core.Coverage.ScanCheckCatalog.For(LocalGuard.Core.Coverage.ScanLedger.CurrentPlatform).Count());
            Assert.Empty(snapshot.Coverage.Checks.Where(c => c.Outcome == LocalGuard.Core.Coverage.CheckOutcome.NotRun).Select(c => c.Id));
            Assert.All(snapshot.Coverage.Gaps, g => Assert.False(string.IsNullOrWhiteSpace(g.Reason)));

            Assert.DoesNotContain(snapshot.SoftwareInventory.Applications,
                a => a.Source == "dotnet-tool" && (a.Name == "The" || a.Name == "*" || a.Name == "No"));
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }
}
