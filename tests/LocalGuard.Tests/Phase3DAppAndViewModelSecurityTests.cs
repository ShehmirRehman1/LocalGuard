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

public sealed class Phase3DAppAndViewModelSecurityTests
{
#if DEBUG
    [Fact]
    public void The_showcase_data_fills_every_page()
    {
        using var env = new AppTestEnv();

        env.Main.LoadSyntheticDemoSnapshot();

        Assert.True(env.Main.Activity.Checks.HasChecks);
        Assert.NotEmpty(env.Main.Hardware.Disks);
        Assert.NotEmpty(env.Main.Security.FilteredSecurityChecks);
    }
#endif

    [Fact]
    public void A_database_that_had_to_be_started_again_is_said_until_dismissed()
    {
        using var damaged = new AppTestEnv(withDamagedDatabase: true);
        using var healthy = new AppTestEnv();

        Assert.Contains("deleted", damaged.Main.StorageWarningText, StringComparison.Ordinal);
        Assert.Empty(healthy.Main.StorageWarningText);

        damaged.Main.DismissStorageWarningCommand.Execute(null);
        Assert.Empty(damaged.Main.StorageWarningText);
    }

    [Fact]
    public async Task MainViewModel_ConfirmAction_FailsClosedWhenDelegateIsNull()
    {
        using var env = new AppTestEnv();
        env.Main.ConfirmActionAsync = null;

        var ok = await env.Main.ConfirmActionOrDefaultAsync(
            "Run Elevated",
            "Winget",
            SafetyClassification.Elevated,
            "Test fail-closed confirmation");

        Assert.False(ok);
        Assert.Contains("Confirmation dialog unavailable", env.Main.StatusMessage);
    }

    [Fact]
    public async Task MainViewModel_EveryAdminAction_IsExplainedFirst_AndStopsWhenDeclined()
    {
        using var env = new AppTestEnv();
        var asked = new List<ActionConfirmationSpec>();
        env.Main.ConfirmActionSpecAsync = spec => { asked.Add(spec); return Task.FromResult(false); };

        var actions = Enum.GetValues<BrokerActionId>();
        foreach (var action in actions)
        {
            var result = await env.Main.ExecuteBrokerWithResultAsync(action, null, "test");
            Assert.Equal(1223, result.ExitCode);
        }

        Assert.Equal(actions.Length, asked.Count);
        Assert.Empty(env.Broker.SingleCalls);
        if (OperatingSystem.IsWindows()) Assert.All(asked, spec => Assert.False(string.IsNullOrWhiteSpace(spec.AdminPromptNote), spec.Title));
    }

    /// <summary>During a wait of many minutes, the line at the top must say what LocalGuard waits for.</summary>
    [Fact]
    public void WhileSomethingRuns_TheTopLineIsNeverEmpty_AndShowsWhatAPageSays()
    {
        using var env = new AppTestEnv();

        Assert.True(env.Main.TryAcquireBusy());
        Assert.Equal("Working…", env.Main.ActiveOperationText);
        env.Main.SetStatusWithAutoToast("The uninstaller of Acme Paint is open.");
        Assert.Equal("The uninstaller of Acme Paint is open.", env.Main.ActiveOperationText);

        env.Main.ReleaseBusy();
        env.Main.SetStatusWithAutoToast("Done.");
        Assert.Empty(env.Main.ActiveOperationText);
    }

    [Fact]
    public async Task MainViewModel_BusyGate_IsAtomicAndPostOperationRescanExecutes()
    {
        using var env = new AppTestEnv();
        env.Main.ConfirmActionAsync = (_, _, _, _) => Task.FromResult(true);

        Assert.True(env.Main.TryAcquireBusy());
        var said = new List<string>();
        env.Main.ShowTypedToast = toast => said.Add(toast.Message);
        for (var click = 0; click < 2; click++)
        {
            said.Clear();
            Assert.False(env.Main.TryAcquireBusy());
            Assert.Contains("Another LocalGuard task", Assert.Single(said), StringComparison.Ordinal);
        }

        env.Main.ShowTypedToast = null;
        env.Main.ReleaseBusy();

        Assert.Equal(0, env.OsHw.CallCount);
        await env.Main.RunQuickLocalScanCommand.ExecuteAsync(null);
        Assert.Equal(1, env.OsHw.CallCount);
        Assert.False(env.Main.IsScanning);

        // Mutating broker action must trigger post-operation rescan inside the same busy guard
        await env.Main.Overview.RunFindingActionCommand.ExecuteAsync(new DiagnosticFinding
        {
            Title = "Test Winget Update",
            SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage,
            SuggestedTargetId = "Git.Git"
        });

        Assert.Single(env.Broker.SingleCalls);
        Assert.Equal(2, env.OsHw.CallCount);
        Assert.False(env.Main.IsScanning);
    }

    [Fact]
    public void UpdateChoices_AreRemembered_AndUnreadableValuesMeanTheDefault()
    {
        using var env = new AppTestEnv();
        Assert.Equal(new UpdateChoices(), env.Db.GetUpdateChoices());

        var chosen = new UpdateChoices(UpdateScope.SecurityOnly, IncludePreviews: true);
        env.Db.SetUpdateChoices(chosen);
        Assert.Equal(chosen, env.Db.GetUpdateChoices());

        env.Db.SetSetting("updates.scope", "7");
        Assert.Equal(UpdateScope.Everything, env.Db.GetUpdateChoices().Scope);
    }

    [Fact]
    public void MainViewModel_ScreensShareTheUpdateChoices()
    {
        using var env = new AppTestEnv();

        env.Main.Settings.SelectedUpdateScope = UpdateScope.SecurityOnly;
        Assert.Equal(UpdateScope.SecurityOnly, env.Main.Updates.SelectedScope);

        env.Main.Settings.IncludePreviews = true;
        env.Main.Updates.SelectedScope = UpdateScope.Everything;
        Assert.Equal(UpdateScope.Everything, env.Main.Settings.SelectedUpdateScope);
        Assert.Equal(new UpdateChoices(UpdateScope.Everything, IncludePreviews: true), env.Db.GetUpdateChoices());
    }

    [Fact]
    public void MainViewModel_RetentionIsKeptWithinItsLimits()
    {
        using var env = new AppTestEnv();

        env.Main.Settings.RetentionCount = 9999;
        Assert.Equal(200, env.Main.Settings.RetentionCount);
        Assert.Equal("200", env.Db.GetSetting("ui.retention_count"));

        env.Main.Settings.RetentionCount = 1;
        Assert.Equal(5, env.Main.Settings.RetentionCount);
        Assert.Equal("5", env.Db.GetSetting("ui.retention_count"));
    }

    [Theory]
    [InlineData("WinGet", "Git.Git", true)]
    [InlineData("Chocolatey", "git", true)]
    [InlineData("npm", "@openai/codex", true)]
    [InlineData("pnpm", "typescript", true)]
    [InlineData("Scoop", "main/ripgrep", true)]
    [InlineData("npm", "attacker/repo", false)]
    [InlineData("npm", "../evil-dir", false)]
    [InlineData("npm", "--registry=https://evil.test", false)]
    [InlineData("pnpm", "-g", false)]
    [InlineData("Scoop", @"C:\evil\app.json", false)]
    [InlineData("WinGet", "Git.Git --override evil", false)]
    [InlineData("WinGet", "..\\evil", false)]
    [InlineData("UnknownSource", "pkg", false)]
    public void RecoveryViewModel_IsSafeManifestPackageId_BlocksTraversalGithubAndFlags(
        string source,
        string packageId,
        bool expected)
    {
        Assert.Equal(expected, LocalGuard.Core.Manifests.WorkstationManifestService.CanInstall(source, packageId));
    }

    [Fact]
    public async Task RecoveryViewModel_InstallMissingPackage_RequiresConfirmationAndBlocksInjection()
    {
        using var env = new AppTestEnv();
        var confirmCalls = 0;
        env.Main.ConfirmActionAsync = (_, _, _, _) =>
        {
            confirmCalls++;
            return Task.FromResult(false);
        };

        await env.Main.Recovery.InstallMissingPackageCommand.ExecuteAsync(new ManifestPackageEntry
        {
            Source = "npm",
            Id = "attacker/repo",
            Name = "Malicious"
        });
        Assert.Equal(0, confirmCalls);
        Assert.Contains("is not a valid name", env.Main.StatusMessage);

        // Even safe WinGet ID requires confirmation and is blocked when declined
        await env.Main.Recovery.InstallMissingPackageCommand.ExecuteAsync(new ManifestPackageEntry
        {
            Source = "WinGet",
            Id = "Git.Git",
            Name = "Git"
        });
        Assert.Equal(1, confirmCalls);
        Assert.Empty(env.Broker.SingleCalls);
    }

    [Fact]
    public void RecoveryViewModel_BuildScheduleSpec_RejectsInvalidTimeAndHandlesNulls()
    {
        using var env = new AppTestEnv();

        env.Main.Recovery.SelectedScheduleFrequency = "WEEKLY";
        env.Main.Recovery.SelectedScheduleDay = "MON";
        env.Main.Recovery.ScheduleTimeText = "09:30";
        Assert.Equal("WEEKLY:MON@09:30", env.Main.Recovery.BuildScheduleSpec());

        env.Main.Recovery.ScheduleTimeText = "99:99";
        Assert.Null(env.Main.Recovery.BuildScheduleSpec());

        env.Main.Recovery.ScheduleTimeText = null!;
        Assert.Null(env.Main.Recovery.BuildScheduleSpec());

        env.Main.Recovery.ScheduleTimeText = "10:00";
        env.Main.Recovery.SelectedScheduleDay = "INVALID";
        Assert.Null(env.Main.Recovery.BuildScheduleSpec());
    }

    [Fact]
    public void ShellLauncher_BlocksNonHttpsUrlsAndPathTraversalAndExecutables()
    {
        Assert.True(ShellLauncher.TryValidateHttpsUrl("https://github.com/example/repo", out _, out _));
        Assert.False(ShellLauncher.TryValidateHttpsUrl("http://example.com", out _, out _));
        Assert.False(ShellLauncher.TryValidateHttpsUrl("file:///C:/Windows/System32/cmd.exe", out _, out _));
        Assert.False(ShellLauncher.TryValidateHttpsUrl(@"\\server\share\file", out _, out _));
        Assert.False(ShellLauncher.TryValidateHttpsUrl("https://example.com\n--flag", out _, out _));

        var rootDir = Path.Combine(Path.GetTempPath(), $"lg-shell-test-{Guid.NewGuid():N}");
        var subDir = Path.Combine(rootDir, "reports");
        Directory.CreateDirectory(subDir);
        var htmlFile = Path.Combine(subDir, "report.html");
        var batFile = Path.Combine(subDir, "payload.bat");
        var outsideFile = Path.Combine(Path.GetTempPath(), $"lg-outside-{Guid.NewGuid():N}.txt");
        File.WriteAllText(htmlFile, "<html></html>");
        File.WriteAllText(batFile, "@echo off");
        File.WriteAllText(outsideFile, "outside");

        try
        {
            Assert.True(ShellLauncher.TryValidateLocalPath(htmlFile, rootDir, mustBeDirectory: false, out _, out _));
            Assert.True(ShellLauncher.TryValidateLocalPath(subDir, rootDir, mustBeDirectory: true, out _, out _));
            Assert.False(ShellLauncher.TryValidateLocalPath(batFile, rootDir, mustBeDirectory: false, out _, out _));
            Assert.False(ShellLauncher.TryValidateLocalPath(outsideFile, rootDir, mustBeDirectory: false, out _, out _));
            Assert.False(ShellLauncher.TryValidateLocalPath(Path.Combine(rootDir, "..", Path.GetFileName(outsideFile)), rootDir, mustBeDirectory: false, out _, out _));
        }
        finally
        {
            try { if (Directory.Exists(rootDir)) Directory.Delete(rootDir, recursive: true); } catch { /* Cleanup */ }
            try { if (File.Exists(outsideFile)) File.Delete(outsideFile); } catch { /* Cleanup */ }
        }
    }

    [Fact]
    public async Task UpdatesDiagnosticsPipelineViewModels_RequireConfirmationBeforeMutations()
    {
        using var env = new AppTestEnv();
        var prompts = 0;
        env.Main.ConfirmActionAsync = (_, _, _, _) =>
        {
            prompts++;
            return Task.FromResult(false);
        };

        await env.Main.RunQuickLocalScanCommand.ExecuteAsync(null);
        await env.Main.Diagnostics.CleanUserPathCommand.ExecuteAsync(null);
        await env.Main.Diagnostics.RestoreUserPathCommand.ExecuteAsync(null);
        await env.Main.Pipeline.RunFullSafePipelineCommand.ExecuteAsync(null);
        await env.Main.Pipeline.RollbackVerificationItemCommand.ExecuteAsync(new PipelineVerificationItem
        {
            Name = "Git",
            Id = "Git.Git",
            Source = "WinGet",
            RollbackVersion = "2.48.0"
        });
        await env.Main.Updates.ApplyUpdatePlanCommand.ExecuteAsync(null);

        Assert.Equal(5, prompts);
        Assert.Empty(env.Broker.SingleCalls);
        Assert.Empty(env.Broker.BatchCalls);
    }

    [Fact]
    public async Task HardwareViewModel_BackupDrivers_DoesNotRecordFailedBrokerRun()
    {
        using var env = new AppTestEnv();
        env.Main.ConfirmActionAsync = (_, _, _, _) => Task.FromResult(true);
        env.Broker.NextSingleResult = new BrokerResult
        {
            Succeeded = false,
            ExitCode = 1,
            Summary = "Simulated DISM export failure"
        };

        await env.Main.Hardware.BackupDriversCommand.ExecuteAsync(null);

        Assert.Single(env.Broker.SingleCalls);
        Assert.Empty(env.Db.GetDriverBackups());
    }

    [Fact]
    public async Task ViewModels_HandleClearedNullSearchStringsWithoutThrowing()
    {
        using var env = new AppTestEnv();
        await env.Main.RunQuickLocalScanCommand.ExecuteAsync(null);

        env.Main.Updates.UpdateSearchQuery = null!;
        env.Main.Applications.AppSearchQuery = null!;
        env.Main.Applications.SelectedAppSource = null!;
        env.Main.Hardware.DriverSearchQuery = null!;
        env.Main.Security.SecuritySearchQuery = null!;
        env.Main.Activity.AuditSearchQuery = null!;
        env.Main.Settings.NewExcludePackageId = null!;
        env.Main.Settings.LicenseKeyInput = null!;
        env.Main.Settings.AddExclusionCommand.Execute(null);
        env.Main.Settings.ActivateLicenseCommand.Execute(null);

        Assert.True(env.Main.Applications.FilteredApplications.Count >= 0);
        Assert.True(env.Main.Updates.FilteredPlanItems.Count >= 0);
    }

    [Fact]
    public void Program_EvaluateCliUpdateExitCode_ReflectsCancelFailureAndSuccess()
    {
        Assert.Equal(130, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult { Cancelled = true, SafetyGuardPassed = false }));
        Assert.Equal(1, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult { SafetyGuardPassed = false }));
        Assert.Equal(1, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult { SafetyGuardPassed = true, OverallStatus = HealthStatus.Critical }));
        Assert.Equal(1, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult
        {
            SafetyGuardPassed = true,
            OverallStatus = HealthStatus.AttentionRequired,
            Stages = [new PipelineStageState { Stage = PipelineStageId.Execute, Status = PipelineStageStatus.Failed }]
        }));
        Assert.Equal(1, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult
        {
            OverallStatus = HealthStatus.AttentionRequired,
            VerificationItems = [new PipelineVerificationItem { ExecutionOutcome = "Succeeded" }, new PipelineVerificationItem { ExecutionOutcome = "Failed" }]
        }));
        Assert.Equal(1, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult { OverallStatus = HealthStatus.Healthy, SourcesWithoutAnswer = [new CheckRecord()] }));
        Assert.Equal(0, LocalGuard.App.Program.EvaluateCliUpdateExitCode(new PipelineRunResult
        {
            SafetyGuardPassed = true,
            OverallStatus = HealthStatus.Healthy,
            Stages = [new PipelineStageState { Stage = PipelineStageId.Execute, Status = PipelineStageStatus.Succeeded }]
        }));
    }

    [Fact]
    public void StatusConverters_ReuseStaticBrushInstances()
    {
        var h1 = HealthStatusToBrushConverter.Instance.Convert(HealthStatus.Healthy, typeof(object), null, CultureInfo.InvariantCulture);
        var h2 = HealthStatusToBrushConverter.Instance.Convert(HealthStatus.Healthy, typeof(object), null, CultureInfo.InvariantCulture);
        Assert.Same(h1, h2);

        var s1 = SeverityToBrushConverter.Instance.Convert(FindingSeverity.Critical, typeof(object), null, CultureInfo.InvariantCulture);
        var s2 = SeverityToBrushConverter.Instance.Convert(FindingSeverity.Critical, typeof(object), null, CultureInfo.InvariantCulture);
        Assert.Same(s1, s2);

        var p1 = PipelineStageStatusToBrushConverter.Instance.Convert(PipelineStageStatus.Succeeded, typeof(object), null, CultureInfo.InvariantCulture);
        var p2 = PipelineStageStatusToBrushConverter.Instance.Convert(PipelineStageStatus.Succeeded, typeof(object), null, CultureInfo.InvariantCulture);
        Assert.Same(p1, p2);
    }

    [Fact]
    public async Task BackgroundCheck_CountsFromTheLastCheck_NotFromTheStartOfTheProgram()
    {
        using var env = new AppTestEnv();
        var now = DateTimeOffset.UtcNow;
        Assert.False(env.Main.IsBackgroundCheckDue(now)); // off by default

        env.Main.Settings.BackgroundCheckIntervalHours = 24;
        Assert.True(env.Main.IsBackgroundCheckDue(now)); // never checked

        await env.Main.RunBackgroundCheckAsync();
        now = DateTimeOffset.UtcNow;
        Assert.False(env.Main.IsBackgroundCheckDue(now.AddHours(23)));
        Assert.True(env.Main.IsBackgroundCheckDue(now.AddHours(24.1)));
        Assert.True(env.Main.IsBackgroundCheckDue(now.AddDays(-2))); // the clock was wrong before
    }

    [Fact]
    public async Task BackgroundCheck_ShowsAnAttackOnce_ThroughTheGivenSender()
    {
        var hole = new HoleRange { Before = "2.50.0", Ids = ["CVE-2026-0001"], Exploited = ["CVE-2026-0001"], Severity = FindingSeverity.High };
        using var env = new AppTestEnv(list: new HoleFeed { GeneratedUtc = DateTimeOffset.UtcNow, Products = [new HoleProduct { Id = "git", Name = "Git", PackageIds = ["Git.Git"], Holes = [hole] }] });

        await env.Main.RunBackgroundCheckAsync();
        await env.Main.RunBackgroundCheckAsync();

        Assert.Equal("Attackers are using a hole in Git", Assert.Single(env.Shown).Title);
    }

    private sealed class AppTestEnv : IDisposable
    {
        private readonly string _tempDir;
        public List<(string Title, string Body)> Shown { get; } = [];
        public LocalGuardDb Db { get; }
        public StubOsHwProvider OsHw { get; } = new();
        public StubBrokerClient Broker { get; } = new();
        public MainViewModel Main { get; }

        public AppTestEnv(bool withDamagedDatabase = false, HoleFeed? list = null)
        {
            _tempDir = Path.Combine(Path.GetTempPath(), $"lg-app-test-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_tempDir);
            var database = Path.Combine(_tempDir, "localguard.db");
            if (withDamagedDatabase) File.WriteAllText(database, "this is not a database");
            Db = new LocalGuardDb(database);
            Db.SetUpdateWaitDays(0);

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
                NullLocalGuardLogger.Instance,
                $"LocalGuard.Test.Maint.{Guid.NewGuid():N}");
            Main.IncludeOnlineChecks = true;
        }

        public void Dispose()
        {
            try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    private sealed class StubOsHwProvider : IOsAndHardwareProvider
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

    private sealed class StubBrokerClient : IBrokerClient
    {
        public List<BrokerRequest> SingleCalls { get; } = [];
        public List<BrokerBatchRequest> BatchCalls { get; } = [];
        public BrokerResult? NextSingleResult { get; set; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct)
        {
            SingleCalls.Add(request);
            return Task.FromResult(NextSingleResult ?? new BrokerResult { Succeeded = true, ExitCode = 0, Summary = "OK" });
        }

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken ct)
        {
            BatchCalls.Add(request);
            return Task.FromResult(new BrokerBatchResult { Succeeded = true });
        }
    }
}
