using System.Diagnostics;
using LocalGuard.Broker;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Runs the broker's fixed scripts in Windows PowerShell with Windows components replaced by stubs.</summary>
public sealed class BrokerScriptTests
{
    private const string First = "11111111-1111-1111-1111-111111111111";
    private const string Second = "22222222-2222-2222-2222-222222222222";

    [Fact]
    public async Task WindowsUpdate_WithTarget_InstallsOnlyThatUpdate()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, output) = await RunAsync(UpdateStub(resultCode: 2) + BrokerScripts.BuildWindowsUpdateInstall(Second));
        Assert.Equal(0, exit);
        Assert.Contains($"INSTALLED:{Second};", output, StringComparison.Ordinal);
        Assert.DoesNotContain(First, output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WindowsUpdate_WithoutTarget_InstallsEverythingPending()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, output) = await RunAsync(UpdateStub(resultCode: 2) + BrokerScripts.BuildWindowsUpdateInstall(null));
        Assert.Equal(0, exit);
        Assert.Contains($"INSTALLED:{First},{Second};", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WindowsUpdate_SucceededWithErrors_IsReportedAsFailure()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, _) = await RunAsync(UpdateStub(resultCode: 3) + BrokerScripts.BuildWindowsUpdateInstall(First));
        Assert.Equal(1, exit);
    }

    [Fact]
    public async Task WindowsUpdate_ThatNeedsARestart_SaysSo()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, _) = await RunAsync(UpdateStub(resultCode: 2, restart: true) + BrokerScripts.BuildWindowsUpdateInstall(First));
        Assert.Equal(3010, exit);
    }

    [Fact]
    public async Task WindowsUpdate_TargetNoLongerPending_IsReportedAsFailure()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (exit, output) = await RunAsync(UpdateStub(resultCode: 2) + BrokerScripts.BuildWindowsUpdateInstall("33333333-3333-3333-3333-333333333333"));
        Assert.Equal(1, exit);
        Assert.DoesNotContain("INSTALLED", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("$script:n++; [pscustomobject]@{ SequenceNumber = $script:n; CreationTime = '20260101000000.000000-000' }", 0)] // new point created
    [InlineData("[pscustomobject]@{ SequenceNumber = 5; CreationTime = [Management.ManagementDateTimeConverter]::ToDmtfDateTime((Get-Date).AddHours(-3)) }", 0)] // reused today's point
    [InlineData("[pscustomobject]@{ SequenceNumber = 5; CreationTime = [Management.ManagementDateTimeConverter]::ToDmtfDateTime((Get-Date).AddDays(-9)) }", 1)] // silently skipped
    [InlineData("$null", 1)] // none exists
    public async Task RestorePoint_SucceedsOnlyWhenARecentPointExists(string latestPoint, int expectedExit)
    {
        if (!OperatingSystem.IsWindows()) return;
        var stub = $"$script:n = 0; function Checkpoint-Computer {{ param($Description, $RestorePointType) }}; function Get-ComputerRestorePoint {{ [CmdletBinding()] param() {latestPoint} }}; ";
        var (exit, output) = await RunAsync(stub + BrokerScripts.BuildCreateRestorePoint(DateTime.Now));
        Assert.True(exit == expectedExit, output);
    }

    [Fact]
    public async Task RestorePoint_SaysWhenSystemProtectionIsOff()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string stub = "function Checkpoint-Computer { [CmdletBinding()] param($Description, $RestorePointType) Write-Error -Message 'x' -ErrorId 'ServiceDisabled' }; function Get-ComputerRestorePoint { [CmdletBinding()] param() }; ";
        var (exit, output) = await RunAsync(stub + BrokerScripts.BuildCreateRestorePoint(DateTime.Now));
        Assert.Equal(1, exit);
        Assert.Equal("System Protection is turned off in Windows, so no restore point can be made.", output.Trim());
    }

    private static string UpdateStub(int resultCode, bool restart = false) => $$"""
        function New-Object { param($ComObject)
          if ($ComObject -eq 'Microsoft.Update.UpdateColl') { return ,(New-Item0) }
          $updates = @('{{First}}','{{Second}}') | ForEach-Object { [pscustomobject]@{ EulaAccepted = $true; Identity = [pscustomobject]@{ UpdateID = $_ } } }
          $searcher = [pscustomobject]@{ Found = $updates } | Add-Member -PassThru ScriptMethod Search { param($q) [pscustomobject]@{ Updates = $this.Found } }
          $dl = [pscustomobject]@{ Updates = $null } | Add-Member -PassThru ScriptMethod Download { 0 }
          $inst = [pscustomobject]@{ Updates = $null } | Add-Member -PassThru ScriptMethod Install {
            [Console]::WriteLine('INSTALLED:' + (($this.Updates | ForEach-Object { $_.Identity.UpdateID }) -join ',') + ';')
            [pscustomobject]@{ ResultCode = {{resultCode}}; RebootRequired = ${{(restart ? "true" : "false")}} } }
          [pscustomobject]@{ S = $searcher; D = $dl; I = $inst } |
            Add-Member -PassThru ScriptMethod CreateUpdateSearcher { $this.S } |
            Add-Member -PassThru ScriptMethod CreateUpdateDownloader { $this.D } |
            Add-Member -PassThru ScriptMethod CreateUpdateInstaller { $this.I }
        }
        function New-Item0 { ,([System.Collections.ArrayList]::new()) }

        """;

    private static async Task<(int ExitCode, string Output)> RunAsync(string script)
    {
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-Command", script }) psi.ArgumentList.Add(arg);
        using var proc = Process.Start(psi)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2)); // PowerShell can need long to start on a busy PC
        var stdout = proc.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderr = proc.StandardError.ReadToEndAsync(timeout.Token);
        await proc.WaitForExitAsync(timeout.Token);
        return (proc.ExitCode, await stdout + await stderr);
    }
}
