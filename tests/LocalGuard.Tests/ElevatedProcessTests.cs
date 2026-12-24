using System.IO.Pipes;
using System.Text;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>How the administrator helper starts programs and judges how they ended.</summary>
public sealed class ElevatedProcessTests
{
    private static readonly string System32 = Environment.SystemDirectory;
    private static readonly string PowerShell = Path.Combine(System32, "WindowsPowerShell", "v1.0", "powershell.exe");

    /// <summary>People read these sentences in the update list, so no name from the code belongs in them.</summary>
    [Fact]
    public void NoInternalNameIsShown()
    {
        foreach (var action in Enum.GetValues<BrokerActionId>())
        {
            foreach (var exitCode in new[] { 0, 1, 3010 }) Assert.DoesNotContain(action.ToString(), ElevatedProcess.Judge(action, exitCode).Summary, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(BrokerActionId.WingetUpgradePackage)]
    [InlineData(BrokerActionId.WingetInstallPackage)]
    [InlineData(BrokerActionId.WingetRollbackPackage)]
    [InlineData(BrokerActionId.WingetUninstallPackage)]
    [InlineData(BrokerActionId.ChocoUpgradePackage)]
    [InlineData(BrokerActionId.WindowsUpdateInstall)]
    [InlineData(BrokerActionId.DefenderQuickScan)]
    public void ABigInstallIsNotStoppedHalfway(BrokerActionId action) => Assert.True(ElevatedProcess.TimeLimit(action) >= TimeSpan.FromMinutes(60));

    [Theory]
    [InlineData(BrokerActionId.WingetUpgradePackage, 0, true, false)]
    [InlineData(BrokerActionId.WingetUpgradePackage, unchecked((int)0x8A150109), true, true)]
    [InlineData(BrokerActionId.WingetUpgradePackage, unchecked((int)0x8A15010A), false, false)] // a restart is needed before it can be installed
    [InlineData(BrokerActionId.ChocoUpgradePackage, 3010, true, true)]
    [InlineData(BrokerActionId.ChocoUpgradePackage, 1641, true, true)]
    [InlineData(BrokerActionId.DismRestoreHealth, 3010, true, true)]
    [InlineData(BrokerActionId.WindowsUpdateInstall, 3010, true, true)]
    [InlineData(BrokerActionId.EnableLsaRunAsPpl, 3010, false, false)]
    [InlineData(BrokerActionId.ChocoUpgradePackage, 1, false, false)]
    public void DoneButRestartNeededIsNotAFailure(BrokerActionId action, int exitCode, bool succeeded, bool restart)
    {
        var (ok, summary) = ElevatedProcess.Judge(action, exitCode);
        Assert.Equal(succeeded, ok);
        Assert.Equal(restart, summary.Contains("Restart the PC", StringComparison.Ordinal));
    }

    /// <summary>A bare number told nobody that a restart was all it needed.</summary>
    [Theory]
    [InlineData(BrokerActionId.DismStartComponentCleanup, unchecked((int)0x800F0806), false, true)]
    [InlineData(BrokerActionId.WingetUpgradePackage, unchecked((int)0x8A15010A), false, true)]
    [InlineData(BrokerActionId.SfcVerifyOnly, 1, true, true)]
    [InlineData(BrokerActionId.SfcVerifyOnly, 1, false, false)]
    [InlineData(BrokerActionId.ChocoUpgradePackage, 1, true, false)] // may have failed for any other reason
    public void WhenWindowsNeedsARestartFirst_ItSaysSo(BrokerActionId action, int exitCode, bool restartIsPending, bool saysSo)
    {
        var (ok, summary) = ElevatedProcess.Judge(action, exitCode, restartIsPending);
        Assert.False(ok);
        Assert.Equal(saysSo, summary.Contains("needs a restart first", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ModulesFromTheUsersOwnFolderAreNeverLoadedAsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return;
        var result = await AllowlistedProcess.RunAllowlistedProcessAsync(PowerShell, ["-NoProfile", "-Command", "Write-Output $env:PSModulePath; (Get-Command Set-MpPreference).ModuleName"], BrokerActionId.EnableDefenderPuaProtection, null, null, CancellationToken.None);

        Assert.True(result.Succeeded, result.RedactedOutput);
        Assert.DoesNotContain("Documents", result.RedactedOutput, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("v1.0\\Modules", result.RedactedOutput, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TheOutputOfTheWindowsFileCheckIsReadable()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Only the help text: nothing is checked or changed
        var result = await AllowlistedProcess.RunAllowlistedProcessAsync(Path.Combine(System32, "sfc.exe"), ["/?"], BrokerActionId.SfcVerifyOnly, null, null, CancellationToken.None);

        Assert.DoesNotContain('\0', result.RedactedOutput);
        Assert.Contains(result.RedactedOutput, char.IsLetter);
    }

    [Fact]
    public void AProgramThatAnyoneCouldHavePlantedIsRefused()
    {
        if (!OperatingSystem.IsWindows()) return;
        var own = Path.Combine(Path.GetTempPath(), $"lg-owner-{Guid.NewGuid():N}.exe");
        File.WriteAllText(own, "x");
        try
        {
            var user = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
            var security = new FileInfo(own).GetAccessControl();
            security.SetOwner(user);
            new FileInfo(own).SetAccessControl(security);
            Assert.False(ElevatedProcess.BelongsToAdministrators(own));
            Assert.True(ElevatedProcess.BelongsToAdministrators(PowerShell));
            Assert.False(ElevatedProcess.BelongsToAdministrators(own + ".missing"));
        }
        finally
        {
            File.Delete(own);
        }
    }

    [Theory]
    [InlineData("Example.App\n")]
    [InlineData("Example.App\r\n")]
    public void ANameWithALineBreakIsRefused(string id) =>
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WingetUpgradePackage, TargetId = id }).IsValid);

    [Fact]
    public async Task AfterStopTheFinishedStepsAreStillHeard()
    {
        var name = $"lg-test-{Guid.NewGuid():N}";
#pragma warning disable CA2025 // the reading is awaited below, before the pipe is closed
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await using var helper = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(TestContext.Current.CancellationToken), helper.ConnectAsync(TestContext.Current.CancellationToken));
        using var stop = new CancellationTokenSource();
        var heard = new List<string>();

        var reading = BrokerClient.AuthenticateAndReadStreamAsync(server, "token", e => { heard.Add(e.EventType); if (e.EventType == "StepStarted") stop.Cancel(); }, stop.Token);
        await SendAsync("""{"eventType":"Auth","message":"token"}""");
        await SendAsync("""{"eventType":"StepStarted","stepId":"1","message":"a"}""");
        while (!stop.IsCancellationRequested) await Task.Delay(10, TestContext.Current.CancellationToken);
        // Nobody reading would make this wait for ever, and the helper could not write its result
        await SendAsync("""{"eventType":"StepCompleted","stepId":"1","message":"b"}""").WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await helper.DisposeAsync();

        Assert.True(await reading.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.Equal(["StepStarted", "StepCompleted"], heard);
#pragma warning restore CA2025

        async Task SendAsync(string line)
        {
            await helper.WriteAsync(Encoding.UTF8.GetBytes(line + "\n"));
            await helper.FlushAsync();
        }
    }
}
