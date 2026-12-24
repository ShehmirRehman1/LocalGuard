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

        Assert.True(env.Main.Activity.Scan!.Coverage.Checks.Count > 0);
        Assert.NotEmpty(env.Main.Pc.Scan!.HardwareInfo.Disks);
        Assert.NotEmpty(env.Main.Security.Posture.Checks);
    }
#endif

    [Fact]
    public void A_database_that_had_to_be_started_again_is_said_until_dismissed()
    {
        using var damaged = new AppTestEnv(withDamagedDatabase: true);
        using var healthy = new AppTestEnv();

        Assert.Contains("deleted", damaged.Main.Home.StorageWarning, StringComparison.Ordinal);
        Assert.Empty(healthy.Main.Home.StorageWarning);

        damaged.Main.Home.Build("home/warning")!.Buttons[0].Command.Execute(null);
        Assert.Empty(damaged.Main.Home.StorageWarning);
    }

    [Fact]
    public async Task MainViewModel_ConfirmAction_FailsClosedWhenDelegateIsNull()
    {
        using var env = new AppTestEnv();
        List<string> said = [];
        env.Main.ShowToast = toast => said.Add(toast.Message);

        var ok = await env.Main.ConfirmAsync(Question.For(BrokerActionId.CreateRestorePoint, null, "test"));

        Assert.False(ok);
        Assert.Contains("nothing was changed", Assert.Single(said), StringComparison.Ordinal);
    }

    [Fact]
    public async Task MainViewModel_EveryAdminAction_IsExplainedFirst_AndStopsWhenDeclined()
    {
        using var env = new AppTestEnv();
        var asked = new List<Question>();
        env.Main.Ask = spec => { asked.Add(spec); return Task.FromResult(false); };

        var actions = Enum.GetValues<BrokerActionId>();
        foreach (var action in actions)
        {
            var result = await env.Main.ExecuteBrokerWithResultAsync(action, null, "test");
            Assert.Equal(1223, result.ExitCode);
        }

        Assert.Equal(actions.Length, asked.Count);
        Assert.Empty(env.Broker.SingleCalls);
        if (OperatingSystem.IsWindows()) Assert.All(asked, spec => Assert.False(string.IsNullOrWhiteSpace(spec.WindowsAsks), spec.Title));
    }

    /// <summary>During a wait of many minutes, the line at the top must say what LocalGuard waits for.</summary>
    [Fact]
    public void WhileSomethingRuns_TheTopLineIsNeverEmpty_AndShowsWhatAPageSays()
    {
        using var env = new AppTestEnv();

        Assert.True(env.Main.TryAcquireBusy());
        Assert.Equal("Working…", env.Main.ActiveOperationText);
        env.Main.ActiveOperationText = "The uninstaller of Acme Paint is open.";
        Assert.Equal("The uninstaller of Acme Paint is open.", env.Main.Pages.Current!.Lead);

        env.Main.ReleaseBusy();
        Assert.Empty(env.Main.ActiveOperationText);
    }

    [Fact]
    public async Task MainViewModel_BusyGate_IsAtomicAndPostOperationRescanExecutes()
    {
        using var env = new AppTestEnv();
        env.Main.Ask = _ => Task.FromResult(true);

        Assert.True(env.Main.TryAcquireBusy());
        var said = new List<string>();
        env.Main.ShowToast = toast => said.Add(toast.Message);
        for (var click = 0; click < 2; click++)
        {
            said.Clear();
            Assert.False(env.Main.TryAcquireBusy());
            Assert.Contains("Another LocalGuard task", Assert.Single(said), StringComparison.Ordinal);
        }

        env.Main.ShowToast = null;
        env.Main.ReleaseBusy();

        Assert.Equal(0, env.OsHw.CallCount);
        await env.Main.RunQuickLocalScanCommand.ExecuteAsync(null);
        Assert.Equal(1, env.OsHw.CallCount);
        Assert.False(env.Main.IsScanning);

        // Mutating broker action must trigger post-operation rescan inside the same busy guard
        env.Main.Home.Show(new DeviceScanSnapshot
        {
            Findings = [new DiagnosticFinding { RuleId = "test.update", Severity = FindingSeverity.High, Title = "Test Winget Update", SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage, SuggestedTargetId = "Git.Git" }]
        }, null);
        await env.Main.Home.Build("home/test.update")!.Buttons[0].Command.ExecuteAsync(null);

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
}
