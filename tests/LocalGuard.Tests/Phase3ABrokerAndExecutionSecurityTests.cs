using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Phase3ABrokerAndExecutionSecurityTests : IDisposable
{
    private readonly string _tempRoot = BuildCanonicalTempRoot();

    private static string BuildCanonicalTempRoot()
    {
        var baseTemp = Path.GetTempPath();
        // macOS /var is an OS-immutable symlink to /private/var; canonicalize so tests exercise inner links rather than rejecting /var itself.
        if (OperatingSystem.IsMacOS() && baseTemp.StartsWith("/var/", StringComparison.Ordinal))
        {
            baseTemp = "/private" + baseTemp;
        }
        return Path.Combine(baseTemp, $"localguard-3a-tests-{Guid.NewGuid():N}");
    }

    public Phase3ABrokerAndExecutionSecurityTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { /* Cleanup */ }
    }

    [Theory]
    [InlineData("--config=evil")]
    [InlineData("-y")]
    [InlineData("/Users/Public/evil.nupkg")]
    [InlineData("/tmp/evil.rpm")]
    [InlineData("/tmp/evil.rb")]
    [InlineData("C:\\evil.nupkg")]
    [InlineData("foo..bar")]
    [InlineData("foo…bar")]
    [InlineData(".hidden")]
    public void BrokerExecutor_RejectsLeadingHyphens_And_PathPayloads(string payload)
    {
        var actions = new[]
        {
            BrokerActionId.WingetUpgradePackage,
            BrokerActionId.ChocoUpgradePackage,
            BrokerActionId.AptUpgradePackage,
            BrokerActionId.DnfUpgradePackage,
            BrokerActionId.PacmanUpgradePackage,
            BrokerActionId.SnapRefreshPackage,
            BrokerActionId.PowerShellUpdateModule,
            BrokerActionId.WslDistroUpdate
        };

        foreach (var action in actions)
        {
            var res = BrokerRequestRules.ValidateRequest(new BrokerRequest
            {
                Action = action,
                TargetId = payload
            });
            Assert.False(res.IsValid, $"Action {action} unexpectedly accepted '{payload}'");
        }
    }

    [Fact]
    public void BrokerExecutor_Enforces_ExactLengthBoundaries()
    {
        var max128 = new string('a', 128);
        var tooLong129 = new string('a', 129);
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetUpgradePackage, TargetId = max128 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetUpgradePackage, TargetId = tooLong129 }).IsValid);

        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.PowerShellUpdateModule, TargetId = max128 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.PowerShellUpdateModule, TargetId = tooLong129 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.PowerShellUpdateModule, TargetId = "." }).IsValid);

        // Driver export slug boundary (64 vs 65) + '.' rejection
        var max64 = new string('b', 64);
        var tooLong65 = new string('b', 65);
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ExportDriversBackup, TargetId = max64 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ExportDriversBackup, TargetId = tooLong65 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ExportDriversBackup, TargetId = "." }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ExportDriversBackup, TargetId = "a/b" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ExportDriversBackup, TargetId = @"a\b" }).IsValid);

        // Rollback version boundaries (64 vs 65) & leading hyphen rejection
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Git.Git", TargetVersion = max64 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Git.Git", TargetVersion = tooLong65 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Git.Git", TargetVersion = "-1.0.0" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetRollbackPackage, InstallerType = "exe", TargetId = "Git.Git", TargetVersion = "1.0..2" }).IsValid);

        // Optional install version bounds
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ChocoInstallPackage, TargetId = "git", TargetVersion = max64 }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ChocoInstallPackage, TargetId = "git", TargetVersion = tooLong65 }).IsValid);
    }

    [Fact]
    public void BrokerExecutor_BatchValidation_ReportsStepIndex_And_ScheduleArgsNormalizeCase()
    {
        var req = new BrokerBatchRequest
        {
            SessionToken = "tok",
            Steps =
            [
                new BrokerBatchStep { Action = BrokerActionId.DismCheckHealth },
                new BrokerBatchStep { Action = BrokerActionId.WingetUpgradePackage, TargetId = "--bad" }
            ]
        };

        var (ok, err) = BrokerRequestRules.ValidateBatch(req);
        Assert.False(ok);
        Assert.Contains("#2", err, StringComparison.Ordinal);

        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = "daily@09:30" }).IsValid);
        var script = BrokerSchedule.BuildScheduleScript(@"C:\Program Files\LocalGuard\LocalGuard.App.exe", "daily@09:30");
        Assert.Contains("-Daily -At '09:30'", script, StringComparison.Ordinal);
        Assert.Contains("-RunLevel Limited", script, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => BrokerSchedule.BuildScheduleScript(@"C:\LocalGuard\LocalGuard.App.exe", "INVALID@99:99"));
    }

    [Fact]
    public void BrokerProgramHelpers_ParsesCliArgs_And_RejectsMalformedFlags()
    {
        var id = new string('a', 32);
        var okArgs = BrokerProgramHelpers.ParseCliArgs(
        [
            "--batch-request", $@"C:\Users\alice\AppData\Local\LocalGuard\ipc\localguard-batch-{id}.json",
            "--pipe", $"LocalGuard.Broker.{id}",
            "--result", $@"C:\Users\alice\AppData\Local\LocalGuard\ipc\localguard-batch-res-{id}.json"
        ]);
        Assert.Null(okArgs.ParseError);
        Assert.True(okArgs.IsBatchMode);

        Assert.NotNull(BrokerProgramHelpers.ParseCliArgs(["--request", "--result", "foo.json"]).ParseError);
        Assert.NotNull(BrokerProgramHelpers.ParseCliArgs(["--unknown", "val"]).ParseError);
        Assert.NotNull(BrokerProgramHelpers.ParseCliArgs(["--request"]).ParseError);
        Assert.NotNull(BrokerProgramHelpers.ParseCliArgs(["--request", "a", "--batch-request", "b"]).ParseError);
        Assert.NotNull(BrokerProgramHelpers.ParseCliArgs(["positional"]).ParseError);
    }

    [Fact]
    public void BrokerProgramHelpers_ConfinesIpcPaths_And_ValidatesPipeNames()
    {
        var hex = "0123456789abcdef0123456789abcdef";
        Assert.True(BrokerProgramHelpers.IsValidPipeName($"LocalGuard.Broker.{hex}"));
        Assert.True(BrokerProgramHelpers.IsValidPipeName($"lgb.{hex[..16]}"));
        Assert.False(BrokerProgramHelpers.IsValidPipeName($"lgb.{hex}"));
        Assert.False(BrokerProgramHelpers.IsValidPipeName($"LocalGuard.Broker.{hex}extra"));
        Assert.False(BrokerProgramHelpers.IsValidPipeName("arbitrary-pipe"));
        Assert.False(BrokerProgramHelpers.IsValidPipeName(null));

        var userDataRoot = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(userDataRoot))
        {
            userDataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share");
        }
        if (OperatingSystem.IsMacOS() && userDataRoot.StartsWith("/var/", StringComparison.Ordinal))
        {
            userDataRoot = "/private" + userDataRoot;
        }
        var ipcDir = Path.Combine(userDataRoot, "LocalGuard", "ipc");
        Directory.CreateDirectory(ipcDir);
        var goodReq = Path.Combine(ipcDir, $"localguard-req-{hex}.json");
        var resFile = Path.Combine(ipcDir, $"localguard-res-{hex}.json");
        try
        {
            File.WriteAllText(goodReq, "{}");

            var (valid, canonical, _) = BrokerProgramHelpers.ValidateIpcFilePath(goodReq, "localguard-req-", mustExist: true);
            Assert.True(valid);
            Assert.Equal(Path.GetFullPath(goodReq), canonical);

            var (badPrefix, _, _) = BrokerProgramHelpers.ValidateIpcFilePath(goodReq, "localguard-batch-", mustExist: true);
            Assert.False(badPrefix);

            var (badSystem, _, _) = BrokerProgramHelpers.ValidateIpcFilePath($@"C:\Windows\System32\LocalGuard\ipc\localguard-req-{hex}.json", "localguard-req-", mustExist: false);
            Assert.False(badSystem);

            var (badDots, _, _) = BrokerProgramHelpers.ValidateIpcFilePath(Path.Combine(ipcDir, "..", "ipc", $"localguard-req-{hex}.json"), "localguard-req-", mustExist: false);
            Assert.False(badDots);

            BrokerProgramHelpers.SafeWriteResultJson(resFile, "{\"succeeded\":true}");
            Assert.Equal("{\"succeeded\":true}", File.ReadAllText(resFile));

            BrokerProgramHelpers.SafeDeleteRequestFile(goodReq);
            Assert.False(File.Exists(goodReq));
        }
        finally
        {
            try { if (File.Exists(goodReq)) File.Delete(goodReq); } catch { /* Cleanup */ }
            try { if (File.Exists(resFile)) File.Delete(resFile); } catch { /* Cleanup */ }
        }
    }

    [WindowsFact]
    public void BrokerExecutor_CleanupWindowsTempSafe_SkipsRecentFilesAndDeletesOldFiles()
    {
        var sandboxTemp = Path.Combine(_tempRoot, "win-temp-sim");
        var subDir = Path.Combine(sandboxTemp, "old-sub");
        Directory.CreateDirectory(subDir);

        var oldFile = Path.Combine(subDir, "old.tmp");
        var recentFile = Path.Combine(sandboxTemp, "recent.tmp");
        File.WriteAllText(oldFile, "old");
        File.WriteAllText(recentFile, "new");
        File.SetCreationTimeUtc(oldFile, DateTime.UtcNow.AddDays(-10));
        File.SetLastWriteTimeUtc(oldFile, DateTime.UtcNow.AddDays(-10));
        File.SetLastWriteTimeUtc(recentFile, DateTime.UtcNow);
        Directory.SetCreationTimeUtc(subDir, DateTime.UtcNow.AddDays(-10));

        var (removed, _) = OldFileCleanup.Delete(sandboxTemp, TimeSpan.FromDays(7), CancellationToken.None);

        Assert.Equal(1, removed);
        Assert.False(File.Exists(oldFile));
        Assert.False(Directory.Exists(subDir));
        Assert.True(File.Exists(recentFile));
    }

    [Fact]
    public async Task BrokerClient_AuthenticateAndReadStreamAsync_RejectsEmptyToken_And_PropagatesCallbackExceptions()
    {
        using var emptyStream = new MemoryStream(Encoding.UTF8.GetBytes("{\"eventType\":\"Auth\",\"message\":\"\"}\n"));
        var emptyRejected = await BrokerClient.AuthenticateAndReadStreamAsync(emptyStream, "", _ => { }, CancellationToken.None);
        Assert.False(emptyRejected);

        var lineOptions = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var sb = new StringBuilder();
        sb.AppendLine(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "Auth", Message = "valid-token" }, lineOptions));
        sb.AppendLine("{not-valid-json");
        sb.AppendLine(JsonSerializer.Serialize(new BrokerStreamEvent { EventType = "OutputLine", Message = "ok" }, lineOptions));

        using var mixedStream = new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString()));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            BrokerClient.AuthenticateAndReadStreamAsync(
                mixedStream,
                "valid-token",
                _ => throw new InvalidOperationException("Callback failure must not be swallowed"),
                CancellationToken.None));
    }

    [Fact]
    public async Task ProcessRunner_RejectsCmdMetacharacters_And_DistinguishesCancellationFromTimeout()
    {
        if (OperatingSystem.IsWindows())
        {
            var batPath = Path.Combine(_tempRoot, "wrapper.cmd");
            await File.WriteAllTextAsync(batPath, "@echo off\r\necho %1\r\n", TestContext.Current.CancellationToken);

            var blocked = await ProcessRunner.RunAsync(batPath, ["safe&calc.exe"], timeoutMs: 60_000, cancellationToken: TestContext.Current.CancellationToken);
            Assert.False(blocked.Started);
            Assert.Contains("metacharacters", blocked.StdErr, StringComparison.OrdinalIgnoreCase);

            var allowed = await ProcessRunner.RunAsync(batPath, ["harmless-pkg"], timeoutMs: 60_000, cancellationToken: TestContext.Current.CancellationToken);
            Assert.True(allowed.Started);
            Assert.Equal(0, allowed.ExitCode);
        }

        // Caller cancellation must throw OperationCanceledException instead of misreporting TimedOut=true
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        var longCmd = OperatingSystem.IsWindows() ? "powershell" : "sh";
        var longArgs = OperatingSystem.IsWindows()
            ? new[] { "-NoProfile", "-Command", "Start-Sleep -Seconds 15" }
            : ["-c", "sleep 15"];

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ProcessRunner.RunAsync(longCmd, longArgs, timeoutMs: 10000, cancellationToken: cts.Token));
    }

    [Fact]
    public async Task MaintenanceExecutionService_PersistsAudit_And_ReportsUnverifiedWhenSmokeFails()
    {
        var dbPath = Path.Combine(_tempRoot, "exec-service.db");
        var db = new LocalGuardDb(dbPath);
        db.Initialize();

        var broker = new DummyBrokerClient();
        var registry = new PackageAdapterRegistry([new ThrowingSmokeAdapter()], NullLocalGuardLogger.Instance);
        var svc = new MaintenanceExecutionService(broker, registry, db);

        var plan = new MaintenancePlan
        {
            Choices = new UpdateChoices(),
            Items =
            [
                new MaintenancePlanItem
                {
                    Order = 1,
                    Disposition = PlanItemDisposition.WillUpdate,
                    Update = new PendingUpdateItem
                    {
                        Name = "DemoTool",
                        Id = "demo.tool",
                        Source = "smoke-fail-stub",
                        CurrentVersion = "1.0.0",
                        AvailableVersion = "1.1.0"
                    }
                }
            ]
        };

        var report = await svc.ExecutePlanAsync(plan, ct: TestContext.Current.CancellationToken);
        Assert.Equal(1, report.SucceededCount);
        Assert.False(report.Items[0].Verified);

        var rollbacks = db.GetRecentRollbackRecords(10);
        Assert.Single(rollbacks);

        var audits = db.GetRecentAuditEvents(10);
        Assert.Single(audits);
        Assert.Equal("Unverified", audits[0].VerificationStatus);
    }

    private sealed class DummyBrokerClient : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerResult { Succeeded = true, ExitCode = 0 });

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true });
    }

    private sealed class ThrowingSmokeAdapter : IPackageManagerAdapter
    {
        public string Id => "smoke-fail-stub";
        public string DisplayName => "Smoke Fail Stub";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback | AdapterCapabilities.SmokeVerify;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) => Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = "Upgraded" });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0 });
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, ExitCode = 0 });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) =>
            throw new InvalidOperationException("Simulated smoke check crash");
    }
}
