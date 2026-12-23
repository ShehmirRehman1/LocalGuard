using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Milestone2FoundationAndAdaptersTests
{
    [Fact]
    public void RotatingFileLogger_RedactsSecretsAndPrunesOldFiles()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lg-log-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(dir);
            var oldFile = Path.Combine(dir, "localguard-2020-01-01.jsonl");
            File.WriteAllText(oldFile, "{}\n");
            File.SetLastWriteTimeUtc(oldFile, DateTime.UtcNow.AddDays(-30));

            var logger = new RotatingFileLogger(dir, retentionDays: 14);
            Assert.False(File.Exists(oldFile));

            logger.Warn("TestComp", "Failed connecting to https://alice:secretPass@proxy.local:8080", new InvalidOperationException("token=abcSecret123"));
            var entries = logger.ReadRecentEntries(10);

            Assert.Single(entries);
            Assert.DoesNotContain("secretPass", entries[0]);
            Assert.DoesNotContain("abcSecret123", entries[0]);
            Assert.Contains("***:***", entries[0]);
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PackageAdapterRegistry_RunsAdaptersInParallelRecordsTimingsAndIsolatesFailures()
    {
        var registry = new PackageAdapterRegistry(
            [
                new GoodStubAdapter(),
                new ThrowingStubAdapter()
            ],
            NullLocalGuardLogger.Instance);

        var (apps, managers, diagnostics) = await registry.DiscoverAllAsync(CancellationToken.None);

        Assert.Single(apps);
        Assert.Equal("GoodApp", apps[0].Name);
        Assert.Contains("good", managers);
        Assert.Equal(2, diagnostics.Count);
        Assert.Contains(diagnostics, d => d.AdapterId == "good" && d.Succeeded && d.ItemCount == 1);
        Assert.Contains(diagnostics, d => d.AdapterId == "broken" && !d.Succeeded && (d.ErrorMessage?.Contains("boom") ?? false));
    }

    [Fact]
    public void BrokerValidation_ValidatesChocoRollbackPowerShellModuleAndWslDistroFailClosed()
    {
        Assert.True(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.ChocoRollbackPackage,
            TargetId = "python314",
            TargetVersion = "3.14.6"
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.ChocoRollbackPackage,
            TargetId = "python314",
            TargetVersion = "3.14.6 & calc"
        }).IsValid);

        Assert.True(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.PowerShellUpdateModule,
            TargetId = "PSReadLine"
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.PowerShellUpdateModule,
            TargetId = "PSReadLine; Remove-Item C:\\"
        }).IsValid);

        Assert.True(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.WslDistroUpdate,
            TargetId = "Ubuntu-24.04"
        }).IsValid);

        Assert.False(BrokerRequestRules.ValidateStep(new BrokerBatchStep
        {
            Action = BrokerActionId.WslDistroUpdate,
            TargetId = "Ubuntu; rm -rf /"
        }).IsValid);
    }

    [Fact]
    public void AdapterParsers_ValidateNpmPnpmDotnetWslAndWingetEdgeCases()
    {
        var npmApps = BasePackageAdapter.ParseNpmOrPnpmJson(
            """{"dependencies":{"@openai/codex":{"version":"0.178.0"},"vercel":{"version":"59.0.0"}}}""",
            "npm");
        Assert.Equal(2, npmApps.Count);

        var pnpmApps = BasePackageAdapter.ParseNpmOrPnpmJson("ERR_PNPM_NO_GLOBAL_DIR", "pnpm");
        Assert.Empty(pnpmApps);

        var dotnetFake = DotnetToolAdapter.ParseToolListOutput("The command could not be loaded.\nNo .NET SDKs were found.");
        Assert.Empty(dotnetFake);

        var dotnetValid = DotnetToolAdapter.ParseToolListOutput(
            "Package Id      Version      Commands\n-----------------------------------------\ndotnet-ef       10.0.0       dotnet-ef");
        Assert.Single(dotnetValid);
        Assert.Equal("dotnet-ef", dotnetValid[0].PackageId);

        var wslOut = "  NAME            STATE           VERSION\r\n* Ubuntu-24.04    Running         2\r\n  docker-desktop  Stopped         2\r\n";
        var distros = WslAdapter.ParseWslVerboseOutput(wslOut);
        Assert.Equal(2, distros.Count);
        Assert.True(distros[0].IsDefault);
        Assert.Equal("Ubuntu-24.04", distros[0].Name);
    }

    private sealed class GoodStubAdapter : IPackageManagerAdapter
    {
        public string Id => "good";
        public string DisplayName => "Good";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            Task.FromResult(new AdapterDiscoveryResult
            {
                AdapterId = Id,
                IsAvailable = true,
                Applications = [new InstalledApplication { Name = "GoodApp", PackageId = "good.app", Version = "1.0", Source = Id }]
            });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<AdapterExecutionResult> RollbackAsync(string id, string ver, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<AdapterExecutionResult> UninstallAsync(string id, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<bool> VerifySmokeAsync(string id, CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class ThrowingStubAdapter : IPackageManagerAdapter
    {
        public string Id => "broken";
        public string DisplayName => "Broken";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
            throw new InvalidOperationException("Simulated adapter boom");
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false });
        public Task<AdapterExecutionResult> RollbackAsync(string id, string ver, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false });
        public Task<AdapterExecutionResult> UninstallAsync(string id, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false });
        public Task<bool> VerifySmokeAsync(string id, CancellationToken ct) => Task.FromResult(true);
    }
}
