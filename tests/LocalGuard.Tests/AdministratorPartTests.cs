using LocalGuard.Broker;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the administrator helper runs for each action, and how it works through a list. Nothing here is really run.</summary>
public sealed class AdministratorPartTests
{
    private const string Update = "11111111-2222-4333-8444-555555555555";

    /// <summary>Every fixed command, written out. A change of any word in one of them must be on purpose.</summary>
    [WindowsTheory]
    [InlineData(BrokerActionId.DefenderUpdateSignatures, "MpCmdRun.exe", "-SignatureUpdate")]
    [InlineData(BrokerActionId.DefenderQuickScan, "MpCmdRun.exe", "-Scan -ScanType 1")]
    [InlineData(BrokerActionId.EnableDefenderPuaProtection, "powershell.exe", "-NoProfile -Command Set-MpPreference -PUAProtection Enabled")]
    [InlineData(BrokerActionId.DisableSmbV1, "powershell.exe", "-NoProfile -Command Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart")]
    [InlineData(BrokerActionId.EnableFirewallAllProfiles, "netsh.exe", "advfirewall set allprofiles state on")]
    [InlineData(BrokerActionId.DismRestoreHealth, "dism.exe", "/Online /Cleanup-Image /RestoreHealth")]
    [InlineData(BrokerActionId.DismStartComponentCleanup, "dism.exe", "/Online /Cleanup-Image /StartComponentCleanup")]
    [InlineData(BrokerActionId.SfcVerifyOnly, "sfc.exe", "/verifyonly")]
    [InlineData(BrokerActionId.SfcScanNow, "sfc.exe", "/scannow")]
    [InlineData(BrokerActionId.WslUpdate, "wsl.exe", "--update")]
    [InlineData(BrokerActionId.RemoveScheduledScanTask, "schtasks.exe", @"/Delete /TN LocalGuard\ScheduledScan /F")]
    [InlineData(BrokerActionId.RemoveAutoUpdateTask, "schtasks.exe", @"/Delete /TN LocalGuard\AutoUpdate /F")]
    public void FixedActions_RunExactlyThisCommand(BrokerActionId action, string program, string arguments)
    {
        var (file, args, extraEnv, supported, error) = BrokerCommands.ResolveCommand(action, null, null, null);

        Assert.True(supported, error);
        Assert.Equal(program, Path.GetFileName(file), ignoreCase: true);
        Assert.Equal(arguments, string.Join(' ', args));
        Assert.Null(extraEnv);
    }

    [WindowsFact]
    public void OptimizingTheDrive_NamesOnlyTheWindowsDrive()
    {
        var (file, args, _, supported, _) = BrokerCommands.ResolveCommand(BrokerActionId.OptimizeSystemDrive, null, null, null);
        Assert.True(supported);
        Assert.Equal("defrag.exe", Path.GetFileName(file), ignoreCase: true);
        Assert.Equal([Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\'), "/O"], args);
    }

    /// <summary>Programs are named by their full path in a protected folder, so a file of the same name elsewhere is never started as administrator.</summary>
    [WindowsFact]
    public void EveryProgram_IsStartedByItsFullProtectedPath()
    {
        string[] protectedFolders =
        [
            Environment.SystemDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        ];
        var built = 0;
        foreach (var step in WindowsSteps())
        {
            var (ok, problem) = BrokerRequestRules.ValidateStep(step);
            Assert.True(ok, $"{step.Action}: {problem}");
            var (file, args, _, supported, error) = BrokerCommands.ResolveCommand(step.Action, step.TargetId, step.TargetVersion, step.InstallerType);
            if (!supported)
            {
                // WinGet, Chocolatey or an installed LocalGuard may be missing on this PC. Then nothing may run, and the reason is said.
                Assert.Null(file);
                Assert.Empty(args);
                Assert.False(string.IsNullOrWhiteSpace(error), $"{step.Action} gives no reason");
                continue;
            }

            built++;
            Assert.True(Path.IsPathFullyQualified(file!), $"{step.Action}: {file}");
            Assert.Contains(protectedFolders, f => file!.StartsWith(f + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(args, string.IsNullOrEmpty);
        }

        Assert.True(built >= 20, $"Only {built} commands were built.");
    }

    /// <summary>An action that nobody carries out would only show up when a person clicks it.</summary>
    [WindowsFact]
    public void EveryAction_IsCarriedOutBySomething()
    {
        var known = WindowsSteps().Select(s => s.Action).ToHashSet();
        foreach (var action in Enum.GetValues<BrokerActionId>())
        {
            var elsewhere = action.ToString() is var name && (name.StartsWith("Apt", StringComparison.Ordinal) || name.StartsWith("Dnf", StringComparison.Ordinal) ||
                name.StartsWith("Pacman", StringComparison.Ordinal) || name.StartsWith("Snap", StringComparison.Ordinal) || name.StartsWith("Mac", StringComparison.Ordinal));
            if (elsewhere)
            {
                var (file, args, _, supported, _) = BrokerCommands.ResolveCommand(action, "some-package", "1.0", null);
                Assert.False(supported, $"{action} is not for Windows");
                Assert.Null(file);
                Assert.Empty(args);
                continue;
            }

            var handled = WindowsCleanup.Handles(action) || ProgramFolderActions.Handles(action) || FirewallRuleActions.Handles(action)
                || known.Contains(action) || action == BrokerActionId.ExportDriversBackup; // makes its folder at once, so it is not built here
            Assert.True(handled, $"Nothing carries out {action}");
        }
    }

    [WindowsFact]
    public void ALinuxUpdateInsideWindows_PassesTheNameAsOneArgument()
    {
        var (_, args, _, supported, _) = BrokerCommands.ResolveCommand(BrokerActionId.WslDistroUpdate, "Ubuntu-24.04", null, null);
        Assert.True(supported);
        Assert.Equal(["-d", "Ubuntu-24.04", "-u", "root", "--", "sh", "-c"], args[..^1]);
        Assert.DoesNotContain("Ubuntu", args[^1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARefusedRequest_IsNotRun()
    {
        var ran = new List<BrokerActionId>();
        var result = await BrokerExecutor.ExecuteAsync(new BrokerRequest { Action = BrokerActionId.WingetUpgradePackage, TargetId = "--all" }, Work(ran), CancellationToken.None);
        Assert.Empty(ran);
        Assert.False(result.Succeeded);
        Assert.Equal(2, result.ExitCode);
        Assert.Contains("TargetId", result.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnAllowedRequest_IsRunOnceWithEverythingItSaid()
    {
        BrokerBatchStep? got = null;
        var result = await BrokerExecutor.ExecuteAsync(
            new BrokerRequest { Action = BrokerActionId.WingetRollbackPackage, TargetId = "Some.Package", TargetVersion = "1.2.3", InstallerType = "msi" },
            (step, _, _) =>
            {
                Assert.Null(got);
                got = step;
                return Task.FromResult(new BrokerResult { Succeeded = true, Summary = "done" });
            }, CancellationToken.None);
        Assert.True(result.Succeeded);
        Assert.Equal((BrokerActionId.WingetRollbackPackage, "Some.Package", "1.2.3", "msi"), (got!.Action, got.TargetId, got.TargetVersion, got.InstallerType));
    }

    [Fact]
    public async Task OneBadStep_StopsTheWholeListBeforeItStarts()
    {
        var ran = new List<BrokerActionId>();
        var events = new List<BrokerStreamEvent>();
        var result = await BrokerExecutor.ExecuteBatchAsync(
            List(Step("a", BrokerActionId.SfcVerifyOnly), new BrokerBatchStep { StepId = "b", Action = BrokerActionId.WingetUpgradePackage, TargetId = "x & calc" }),
            events.Add, Work(ran), CancellationToken.None);

        Assert.Empty(ran);
        Assert.False(result.Succeeded);
        Assert.Equal((0, 2), (result.CompletedCount, result.FailedCount));
        Assert.Equal("Error", Assert.Single(events).EventType);
    }

    [Fact]
    public async Task AFailedStep_IsReportedAndTheRestStillRuns()
    {
        var ran = new List<BrokerActionId>();
        var events = new List<BrokerStreamEvent>();
        var result = await BrokerExecutor.ExecuteBatchAsync(
            List(Step("a", BrokerActionId.SfcVerifyOnly), Step("b", BrokerActionId.WslUpdate), Step("c", BrokerActionId.DefenderQuickScan)),
            events.Add, Work(ran, fails: BrokerActionId.WslUpdate), CancellationToken.None);

        Assert.Equal([BrokerActionId.SfcVerifyOnly, BrokerActionId.WslUpdate, BrokerActionId.DefenderQuickScan], ran);
        Assert.False(result.Succeeded);
        Assert.False(result.Cancelled);
        Assert.Equal((2, 1), (result.CompletedCount, result.FailedCount));
        Assert.Equal([("a", true, 0), ("b", false, 7), ("c", true, 0)], result.StepResults.Select(s => (s.StepId, s.Succeeded, s.ExitCode)));
        Assert.Equal(["StepStarted:a", "OutputLine:a", "StepCompleted:a", "StepStarted:b", "OutputLine:b", "StepCompleted:b", "StepStarted:c", "OutputLine:c", "StepCompleted:c", "BatchCompleted:"],
            events.Select(e => $"{e.EventType}:{e.StepId}"));
        Assert.Equal((false, 1), (events[^1].Succeeded, events[^1].ExitCode));
        Assert.Equal("Batch finished: 2 succeeded, 1 failed.", events[^1].Message);
    }

    [Fact]
    public async Task AListWhereAllWorked_Succeeds()
    {
        var events = new List<BrokerStreamEvent>();
        var result = await BrokerExecutor.ExecuteBatchAsync(List(Step("a", BrokerActionId.SfcVerifyOnly)), events.Add, Work([]), CancellationToken.None);
        Assert.True(result.Succeeded);
        Assert.Equal((true, 0), (events[^1].Succeeded, events[^1].ExitCode));
    }

    [Fact]
    public async Task Cancelling_StopsBeforeTheNextStep()
    {
        using var stop = new CancellationTokenSource();
        var ran = new List<BrokerActionId>();
        var events = new List<BrokerStreamEvent>();
        var work = Work(ran);
        var result = await BrokerExecutor.ExecuteBatchAsync(
            List(Step("a", BrokerActionId.SfcVerifyOnly), Step("b", BrokerActionId.WslUpdate)), events.Add,
            async (step, line, ct) =>
            {
                var done = await work(step, line, ct);
                await stop.CancelAsync();
                return done;
            }, stop.Token);

        Assert.Equal([BrokerActionId.SfcVerifyOnly], ran);
        Assert.True(result.Cancelled);
        Assert.False(result.Succeeded); // the first step worked, but the list was not finished
        Assert.Equal((1, 0), (result.CompletedCount, result.FailedCount));
        Assert.EndsWith("(cancelled).", events[^1].Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CancelledBeforeTheStart_RunsNothing()
    {
        var ran = new List<BrokerActionId>();
        var result = await BrokerExecutor.ExecuteBatchAsync(List(Step("a", BrokerActionId.SfcVerifyOnly)), null, Work(ran), new CancellationToken(canceled: true));
        Assert.Empty(ran);
        Assert.True(result.Cancelled);
        Assert.False(result.Succeeded);
        Assert.Empty(result.StepResults);
    }

    private static BrokerBatchStep Step(string id, BrokerActionId action) => new() { StepId = id, Action = action, DisplayName = id };

    private static BrokerBatchRequest List(params BrokerBatchStep[] steps) => new() { SessionToken = "test", Steps = [.. steps] };

    private static Func<BrokerBatchStep, Action<string>?, CancellationToken, Task<BrokerResult>> Work(List<BrokerActionId> ran, BrokerActionId? fails = null) => (step, line, _) =>
    {
        ran.Add(step.Action);
        line?.Invoke("working");
        return Task.FromResult(new BrokerResult { Succeeded = step.Action != fails, ExitCode = step.Action == fails ? 7 : 0, Summary = "done" });
    };

    /// <summary>One allowed request for every action that starts a program on Windows.</summary>
    private static IEnumerable<BrokerBatchStep> WindowsSteps()
    {
        BrokerActionId[] withoutTarget =
        [
            BrokerActionId.DefenderUpdateSignatures, BrokerActionId.DefenderQuickScan, BrokerActionId.EnableDefenderPuaProtection, BrokerActionId.DisableSmbV1,
            BrokerActionId.EnableFirewallAllProfiles, BrokerActionId.WindowsUpdateInstall, BrokerActionId.DismCheckHealth, BrokerActionId.DismScanHealth,
            BrokerActionId.DismRestoreHealth, BrokerActionId.DismStartComponentCleanup, BrokerActionId.OptimizeSystemDrive, BrokerActionId.SfcVerifyOnly,
            BrokerActionId.SfcScanNow, BrokerActionId.CreateRestorePoint, BrokerActionId.WslUpdate, BrokerActionId.ScheduleScanTask,
            BrokerActionId.ScheduleUnattendedUpdateTask, BrokerActionId.RemoveScheduledScanTask, BrokerActionId.RemoveAutoUpdateTask,
            BrokerActionId.EnableLsaRunAsPpl, BrokerActionId.EnableCoreDefenderAsrAudit, BrokerActionId.CollectPrivilegedHardwareProbe
        ];
        foreach (var action in withoutTarget) yield return new() { Action = action };

        BrokerActionId[] withPackage =
        [
            BrokerActionId.WingetInstallPackage, BrokerActionId.WingetUpgradePackage, BrokerActionId.WingetUninstallPackage, BrokerActionId.ChocoInstallPackage,
            BrokerActionId.ChocoUpgradePackage, BrokerActionId.ChocoUninstallPackage, BrokerActionId.PowerShellUpdateModule, BrokerActionId.PowerShellUninstallModule,
            BrokerActionId.WslDistroUpdate
        ];
        foreach (var action in withPackage) yield return new() { Action = action, TargetId = "Some.Package" };

        yield return new() { Action = BrokerActionId.WingetRollbackPackage, TargetId = "Some.Package", TargetVersion = "1.2.3", InstallerType = "msi" };
        yield return new() { Action = BrokerActionId.ChocoRollbackPackage, TargetId = "Some.Package", TargetVersion = "1.2.3" };
        yield return new() { Action = BrokerActionId.PowerShellRollbackModule, TargetId = "Some.Package", TargetVersion = "1.2.3" };
        yield return new() { Action = BrokerActionId.WindowsDriverInstall, TargetId = Update };
        yield return new() { Action = BrokerActionId.ProtectionTurnOn, TargetId = "driver-blocklist" };
        yield return new() { Action = BrokerActionId.ProtectionUndo, TargetId = "driver-blocklist", TargetVersion = "0" };
    }
}
