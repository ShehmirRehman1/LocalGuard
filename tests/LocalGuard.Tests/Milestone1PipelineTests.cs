using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Milestone1PipelineTests
{
    [Fact]
    public void OfflineLicenseService_UnlocksAllConsumerSafetyFeaturesOnPersonalTier()
    {
        foreach (ProductFeature feature in Enum.GetValues<ProductFeature>())
        {
            Assert.True(OfflineLicenseService.HasFeature(LicenseTier.Personal, feature));
        }
    }

    [Fact]
    public void BrokerBatchValidation_AcceptsValidBatchAndRejectsAnyInvalidStepFailClosed()
    {
        var validBatch = new BrokerBatchRequest
        {
            SessionToken = "valid-session-token-123",
            Steps =
            [
                new BrokerBatchStep { Action = BrokerActionId.CreateRestorePoint, DisplayName = "Restore Point" },
                new BrokerBatchStep { Action = BrokerActionId.WingetUpgradePackage, TargetId = "Microsoft.PowerShell", DisplayName = "PowerShell" },
                new BrokerBatchStep { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Microsoft.PowerShell", TargetVersion = "7.6.10.0", DisplayName = "Rollback PowerShell" }
            ]
        };

        Assert.True(BrokerRequestRules.ValidateBatch(validBatch).IsValid);

        var invalidVersionBatch = new BrokerBatchRequest
        {
            SessionToken = "valid-session-token-123",
            Steps =
            [
                new BrokerBatchStep { Action = BrokerActionId.CreateRestorePoint },
                new BrokerBatchStep { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Microsoft.PowerShell", TargetVersion = "7.6.10 & calc.exe" }
            ]
        };

        Assert.False(BrokerRequestRules.ValidateBatch(invalidVersionBatch).IsValid);
    }

    [Fact]
    public async Task BrokerClient_NamedPipeHandshakeAuthenticatesValidTokenAndRejectsWrongToken()
    {
        var lineOptions = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

        // 1. Valid token authenticates and streams events with secret redaction
        using (var validStream = new MemoryStream())
        {
            await using (var writer = new StreamWriter(validStream, new UTF8Encoding(false), leaveOpen: true))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "Auth", Message = "secret-session-token" }, lineOptions));
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "StepStarted", StepId = "s1", Message = "Starting step 1" }, lineOptions));
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "OutputLine", StepId = "s1", Message = "https://bob:pass123@proxy.local:8080" }, lineOptions));
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "StepCompleted", StepId = "s1", Succeeded = true, ExitCode = 0, Message = "Done" }, lineOptions));
                await writer.FlushAsync(TestContext.Current.CancellationToken);
            }
            validStream.Position = 0;

            var received = new List<BrokerStreamEvent>();
            var ok = await BrokerClient.AuthenticateAndReadStreamAsync(validStream, "secret-session-token", e => received.Add(e), CancellationToken.None);

            Assert.True(ok);
            Assert.Equal(3, received.Count);
            Assert.DoesNotContain("pass123", received[1].Message);
            Assert.Contains("***:***", received[1].Message);
        }

        // 2. Wrong token fails closed immediately without processing stream events
        using (var badStream = new MemoryStream())
        {
            await using (var writer = new StreamWriter(badStream, new UTF8Encoding(false), leaveOpen: true))
            {
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "Auth", Message = "attacker-token" }, lineOptions));
                await writer.WriteLineAsync(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "OutputLine", Message = "Should not be read" }, lineOptions));
                await writer.FlushAsync(TestContext.Current.CancellationToken);
            }
            badStream.Position = 0;

            var received = new List<BrokerStreamEvent>();
            var ok = await BrokerClient.AuthenticateAndReadStreamAsync(badStream, "expected-token", e => received.Add(e), CancellationToken.None);

            Assert.False(ok);
            Assert.Empty(received);
        }
    }

    [Fact]
    public async Task ChronologicalPipeline_DryRunStopsAtSafeguardWithZeroExecutions()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-dry-{Guid.NewGuid():N}.db");
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-dry-kev-{Guid.NewGuid():N}.json");
        try
        {
            var broker = new FakeBrokerClient();
            var engine = BuildFakePipelineEngine(dbPath, kevPath, freeGbOnC: 80.0, broker);

            var result = await engine.RunAsync(new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = true,
                CreateRestorePointBeforeChanges = true
            }, cancellationToken: TestContext.Current.CancellationToken);

            Assert.True(result.SafetyGuardPassed);
            Assert.Equal(PipelineStageStatus.Succeeded, result.Stages.First(s => s.Stage == PipelineStageId.Discover).Status);
            Assert.Equal(PipelineStageStatus.Succeeded, result.Stages.First(s => s.Stage == PipelineStageId.Plan).Status);
            Assert.Equal(PipelineStageStatus.Skipped, result.Stages.First(s => s.Stage == PipelineStageId.Execute).Status);
            Assert.Equal(PipelineStageStatus.Skipped, result.Stages.First(s => s.Stage == PipelineStageId.Verify).Status);
            Assert.Equal(0, broker.BatchCallCount);
            Assert.Equal(0, broker.SingleCallCount);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }

    [Fact]
    public async Task ChronologicalPipeline_DiskSpaceSafetyGuardBlocksExecutionWhenLowSpace()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-low-{Guid.NewGuid():N}.db");
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-low-kev-{Guid.NewGuid():N}.json");
        try
        {
            var broker = new FakeBrokerClient();
            var engine = BuildFakePipelineEngine(dbPath, kevPath, freeGbOnC: 1.1, broker);

            var result = await engine.RunAsync(new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = false,
                MinFreeSystemDriveGb = 2.0
            }, cancellationToken: TestContext.Current.CancellationToken);

            Assert.False(result.SafetyGuardPassed);
            Assert.Equal(PipelineStageStatus.Failed, result.Stages.First(s => s.Stage == PipelineStageId.Safeguard).Status);
            Assert.Equal(PipelineStageStatus.Skipped, result.Stages.First(s => s.Stage == PipelineStageId.Execute).Status);
            Assert.Equal(0, broker.BatchCallCount);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }

    [Fact]
    public async Task ChronologicalPipeline_ExecutesSingleElevatedBatchAndVerifiesVersionDelta()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-exec-{Guid.NewGuid():N}.db");
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-pipe-exec-kev-{Guid.NewGuid():N}.json");
        try
        {
            var broker = new FakeBrokerClient();
            var engine = BuildFakePipelineEngine(dbPath, kevPath, freeGbOnC: 120.0, broker, bumpVersionAfterBatch: true);

            var result = await engine.RunAsync(new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = false,
                CreateRestorePointBeforeChanges = true
            }, cancellationToken: TestContext.Current.CancellationToken);

            Assert.True(result.SafetyGuardPassed);
            Assert.Equal(1, broker.BatchCallCount);
            Assert.Equal(0, broker.SingleCallCount);
            Assert.NotNull(broker.LastBatchRequest);
            // On Windows: restore point + 2 WinGet upgrades in ONE single UAC batch.
            // On macOS/Linux: CreateRestorePoint is Windows-only, so only the 2 upgrades run.
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(BrokerActionId.CreateRestorePoint, broker.LastBatchRequest!.Steps[0].Action);
                Assert.Equal(3, broker.LastBatchRequest.Steps.Count);
            }
            else
            {
                Assert.Equal(BrokerActionId.WingetUpgradePackage, broker.LastBatchRequest!.Steps[0].Action);
                Assert.Equal(2, broker.LastBatchRequest.Steps.Count);
            }

            var pwshVerify = result.VerificationItems.First(v => v.Id == "Microsoft.PowerShell");
            Assert.True(pwshVerify.VersionVerified);
            Assert.Equal("7.6.11.0", pwshVerify.ObservedPostVersion);

            var gitVerify = result.VerificationItems.First(v => v.Id == "Git.Git");
            Assert.Equal("Failed", gitVerify.ExecutionOutcome);
            Assert.True(gitVerify.CanRollback);
            Assert.Equal("2.48.0", gitVerify.RollbackVersion);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }

    private static ChronologicalPipelineEngine BuildFakePipelineEngine(
        string dbPath,
        string kevPath,
        double freeGbOnC,
        FakeBrokerClient broker,
        bool bumpVersionAfterBatch = false)
    {
        var db = new LocalGuardDb(dbPath);
        db.SetUpdateWaitDays(0);
        db.Initialize();
        var advisories = new LocalAdvisoryService(kevPath);
        var softwareProvider = new FakeSoftwareProvider(broker, bumpVersionAfterBatch);
        var orchestrator = new DeviceScanOrchestrator(
            new FakeOsHardwareProvider(freeGbOnC),
            new FakeSecurityProvider(),
            softwareProvider,
            new FakeUpdateProvider(),
            new FakeDiagnosticsProvider(),
            new FakeRecoveryProvider(),
            advisories,
            db);
        return new ChronologicalPipelineEngine(
            orchestrator,
            broker,
            PackageAdapterRegistry.CreateDefault(NullLocalGuardLogger.Instance),
            db,
            NullLocalGuardLogger.Instance);
    }

    private sealed class FakeOsHardwareProvider(double freeGb) : IOsAndHardwareProvider
    {
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken ct) =>
            Task.FromResult((
                new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Version = "25H2", Build = "26200.1000", LifecycleStatus = OsLifecycleStatus.Supported },
                new HardwareInfo
                {
                    Disks = [new DiskHealthInfo { Name = OperatingSystem.IsWindows() ? "Volume C:" : "/", IsLogicalVolume = true, MediaType = "NTFS", HealthStatusText = "Healthy", Status = HealthStatus.Healthy, TotalSizeGb = 500, FreeSpaceGb = freeGb }]
                }));
    }

    private sealed class FakeSecurityProvider : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken ct) =>
            Task.FromResult(new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy, PlainSummary = "OK" }]
            });
    }

    private sealed class FakeSoftwareProvider(FakeBrokerClient broker, bool bumpAfterBatch) : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken ct)
        {
            var pwshVer = (bumpAfterBatch && broker.BatchCallCount > 0) ? "7.6.11.0" : "7.6.10.0";
            return Task.FromResult(new SoftwareInventory
            {
                DetectedManagers = ["WinGet"],
                Applications =
                [
                    new InstalledApplication { Name = "PowerShell", PackageId = "Microsoft.PowerShell", Version = pwshVer, Source = "WinGet" },
                    new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.48.0", Source = "WinGet" }
                ]
            });
        }
    }

    private sealed class FakeUpdateProvider : IUpdateProvider
    {
        public Task<UpdateSummary> CheckUpdatesAsync(bool includeOnlineChecks, IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new UpdateSummary
            {
                OnlineChecksPerformed = includeOnlineChecks,
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "PowerShell", Id = "Microsoft.PowerShell", CurrentVersion = "7.6.10.0", AvailableVersion = "7.6.11.0", Source = "WinGet", SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage },
                    new PendingUpdateItem { Name = "Git", Id = "Git.Git", CurrentVersion = "2.48.0", AvailableVersion = "2.49.0", Source = "WinGet", SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage }
                ]
            });
    }

    private sealed class FakeDiagnosticsProvider : IDiagnosticsProvider
    {
        public Task<DiagnosticsReport> CollectAsync(CancellationToken ct) => Task.FromResult(new DiagnosticsReport());
    }

    private sealed class FakeRecoveryProvider : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken ct) => Task.FromResult(new RecoveryInfo { SystemRestoreEnabled = true });
    }

    private sealed class FakeBrokerClient : IBrokerClient
    {
        public int SingleCallCount { get; private set; }
        public int BatchCallCount { get; private set; }
        public BrokerBatchRequest? LastBatchRequest { get; private set; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct)
        {
            SingleCallCount++;
            return Task.FromResult(new BrokerResult { Succeeded = true, ExitCode = 0, Summary = "OK" });
        }

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken ct)
        {
            BatchCallCount++;
            LastBatchRequest = request;
            var res = new BrokerBatchResult();

            foreach (var step in request.Steps)
            {
                onStreamEvent?.Invoke(new BrokerStreamEvent { EventType = "StepStarted", StepId = step.StepId, Message = $"Running {step.DisplayName}" });
                // Simulate Git.Git failing so we test isolated step failure + rollback recommendation
                var ok = !string.Equals(step.TargetId, "Git.Git", StringComparison.OrdinalIgnoreCase);
                res.StepResults.Add(new BrokerStepResult
                {
                    StepId = step.StepId,
                    Action = step.Action,
                    TargetId = step.TargetId,
                    Succeeded = ok,
                    ExitCode = ok ? 0 : 1,
                    Summary = ok ? "Completed" : "Simulated update failure"
                });
                if (ok) res.CompletedCount++; else res.FailedCount++;
                onStreamEvent?.Invoke(new BrokerStreamEvent { EventType = "StepCompleted", StepId = step.StepId, Succeeded = ok, ExitCode = ok ? 0 : 1, Message = ok ? "Completed" : "Failed" });
            }

            res.Succeeded = res.FailedCount == 0;
            return Task.FromResult(res);
        }
    }
}
