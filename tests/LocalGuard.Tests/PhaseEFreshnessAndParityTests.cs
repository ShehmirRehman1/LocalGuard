using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseEFreshnessAndParityTests
{
    [Fact]
    public void VersionStabilityFilter_Detects_PreReleases_And_Builds_Urls()
    {
        Assert.True(VersionStabilityFilter.IsPreReleaseVersion("2.0.0-beta.1"));
        Assert.True(VersionStabilityFilter.IsPreReleaseVersion("1.4.0-rc2"));
        Assert.True(VersionStabilityFilter.IsPreReleaseVersion("3.15.0a3"));
        Assert.True(VersionStabilityFilter.IsPreReleaseVersion("2026.1.0-preview"));
        Assert.False(VersionStabilityFilter.IsPreReleaseVersion("2.49.0"));
        Assert.False(VersionStabilityFilter.IsPreReleaseVersion("14.2.1"));

        Assert.StartsWith("https://www.npmjs.com/package/", VersionStabilityFilter.BuildPackageInfoUrl("npm", "@openai/codex"));
        Assert.StartsWith("https://pypi.org/project/", VersionStabilityFilter.BuildPackageInfoUrl("pipx", "ruff"));
        Assert.StartsWith("https://winget.run/pkg/", VersionStabilityFilter.BuildPackageInfoUrl("WinGet", "Git.Git"));
    }

    [Fact]
    public void Sqlite_v5_SkippedVersions_And_LatestStable_Planner_Work()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-v5-{Guid.NewGuid():N}.db");
        try
        {
            var db = new LocalGuardDb(dbPath);
            Assert.Equal(SchemaMigrator.CurrentSchemaVersion, db.GetSchemaVersion());

            db.SkipPackageVersion(new SkippedVersionRecord
            {
                Source = "WinGet",
                PackageId = "Example.App",
                SkippedVersion = "2.1.0"
            });

            var skips = db.GetSkippedVersions();
            Assert.Single(skips);

            var snap = new DeviceScanSnapshot
            {
                Updates = new UpdateSummary
                {
                    PendingUpdates =
                    [
                        new PendingUpdateItem { Name = "ExampleApp", Id = "Example.App", Source = "WinGet", CurrentVersion = "2.0.0", AvailableVersion = "2.1.0" },
                        new PendingUpdateItem { Name = "BetaTool", Id = "beta-cli", Source = "npm", CurrentVersion = "1.0.0", AvailableVersion = "2.0.0-rc.1", IsPreRelease = true },
                        new PendingUpdateItem { Name = "StableTool", Id = "stable-cli", Source = "npm", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0" }
                    ]
                }
            };

            var balanced = UpdatePlanner.BuildPlan(snap, MaintenanceProfile.Balanced, skippedVersions: skips);
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, balanced.Items.Single(i => i.Update.Id == "Example.App").Disposition);
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, balanced.Items.Single(i => i.Update.Id == "beta-cli").Disposition);
            Assert.Equal(PlanItemDisposition.WillUpdate, balanced.Items.Single(i => i.Update.Id == "stable-cli").Disposition);

            // Only-source filter skips WinGet while keeping npm
            var onlyNpm = UpdatePlanner.BuildPlan(snap, MaintenanceProfile.Balanced, onlySources: ["npm"]);
            Assert.Equal(PlanItemDisposition.SkippedByPolicy, onlyNpm.Items.Single(i => i.Update.Id == "Example.App").Disposition);
            Assert.Equal(PlanItemDisposition.WillUpdate, onlyNpm.Items.Single(i => i.Update.Id == "stable-cli").Disposition);

            // When 2.1.1 ships later, the 2.1.0 skip no longer blocks automatic update
            snap.Updates.PendingUpdates[0].AvailableVersion = "2.1.1";
            var nextPlan = UpdatePlanner.BuildPlan(snap, MaintenanceProfile.Balanced, skippedVersions: skips);
            Assert.Equal(PlanItemDisposition.WillUpdate, nextPlan.Items.Single(i => i.Update.Id == "Example.App").Disposition);

            db.ClearSkippedVersion("WinGet", "Example.App");
            Assert.Empty(db.GetSkippedVersions());
        }
        finally
        {
            try { File.Delete(dbPath); } catch { }
        }
    }

    [Fact]
    public void BrokerExecutor_Validates_PhaseE_Actions_And_Unattended_Schedule()
    {
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.PowerShellRollbackModule,
            TargetId = "PSReadLine",
            TargetVersion = "2.3.5"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.MicrosoftStoreUninstallPackage,
            TargetId = "Microsoft.WindowsTerminal"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.MicrosoftStoreUninstallPackage,
            TargetId = "*; Remove-Item"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.EnableLsaRunAsPpl }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.EnableCoreDefenderAsrAudit }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ScheduleUnattendedUpdateTask,
            TargetId = "DAILY@03:00"
        }).IsValid);

        var args = BrokerExecutor.BuildScheduleTaskArgs(@"C:\LocalGuard\LocalGuard.App.exe", "DAILY@03:00", unattendedUpdate: true);
        Assert.Contains(@"LocalGuard\AutoUpdate", args);
        Assert.Contains(args, a => a.Contains("--headless-update", StringComparison.Ordinal));
    }

    [Fact]
    public void CliCommandParser_And_NewAdapterParsers_Work()
    {
        var cliDry = CliCommandParser.Parse(["update", "--profile", "Conservative", "--only", "WinGet,npm"]);
        Assert.Equal(CliMode.Update, cliDry.Mode);
        Assert.True(cliDry.DryRun); // Safe default without --yes
        Assert.Equal(MaintenanceProfile.Conservative, cliDry.Profile);
        Assert.Equal(["WinGet", "npm"], cliDry.OnlySources);

        var cliApply = CliCommandParser.Parse(["update", "--yes", "--cleanup", "--notify"]);
        Assert.Equal(CliMode.Update, cliApply.Mode);
        Assert.False(cliApply.DryRun);
        Assert.True(cliApply.Cleanup);
        Assert.True(cliApply.Notify);

        var goApp = GoToolAdapter.ParseGoVersionModuleOutput(
            "foo.exe: go1.24.0\n\tpath\tgithub.com/junegunn/fzf\n\tmod\tgithub.com/junegunn/fzf\tv0.60.0\th1:abc=",
            "fzf",
            @"C:\go\bin\fzf.exe");
        Assert.NotNull(goApp);
        Assert.Equal("github.com/junegunn/fzf", goApp.PackageId);
        Assert.Equal("0.60.0", goApp.Version);

        Assert.Equal("2.1.1", PoetryAdapter.ParsePoetryVersion("Poetry (version 2.1.1)"));

        var composerOut = ComposerAdapter.ParseComposerOutdatedJson("""{"installed":[{"name":"laravel/installer","version":"v5.11.0","latest":"v5.12.0"}]}""");
        Assert.Single(composerOut);
        Assert.Equal("5.12.0", composerOut[0].AvailableVersion);

        var gemOut = GemAdapter.ParseGemOutdated("bundler (2.5.10 < 2.6.2)\nrake (13.1.0 < 13.2.1)");
        Assert.Equal(2, gemOut.Count);
        Assert.Equal("2.6.2", gemOut[0].AvailableVersion);

        if (OperatingSystem.IsWindows())
        {
            var gpus = new List<GpuInfo> { new() { Name = "NVIDIA GeForce RTX 4080" } };
            WindowsOsAndHardwareProvider.ApplyNvidiaSmiOutput(gpus, "NVIDIA GeForce RTX 4080, 46, 12, 1842");
            Assert.Equal(46, gpus[0].TemperatureCelsius);
            Assert.Equal(12, gpus[0].UtilizationPercent);
            Assert.Equal(1842, gpus[0].MemoryUsedMb);
        }
    }

    [Fact]
    public void All_Registered_Adapters_Implement_CheckOutdated_Upgrade_And_SmokeVerify()
    {
        var registry = PackageAdapterRegistry.CreateDefault(NullLocalGuardLogger.Instance);
        var supported = registry.GetSupportedAdapters();

        Assert.All(supported, adapter =>
        {
            Assert.True(adapter.Capabilities.HasFlag(AdapterCapabilities.CheckOutdated), $"Missing CheckOutdated on {adapter.Id}");
            Assert.True(adapter.Capabilities.HasFlag(AdapterCapabilities.Upgrade), $"Missing Upgrade on {adapter.Id}");
            Assert.True(adapter.Capabilities.HasFlag(AdapterCapabilities.SmokeVerify), $"Missing SmokeVerify on {adapter.Id}");
        });

        Assert.NotNull(registry.FindAdapter("go-tool"));
        Assert.NotNull(registry.FindAdapter("poetry"));
        Assert.NotNull(registry.FindAdapter("composer"));
        Assert.NotNull(registry.FindAdapter("gem"));
    }
}
