using System.Diagnostics;
using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>A button that turns protection on must never make the PC weaker than it was, and must say truthfully whether it can be undone.</summary>
public sealed class BasicProtectionTests
{
    private const string Mail = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", Office = "d4f940ab-401b-4efc-aadc-ad5f3c50688a", Drivers = "56a863a9-875e-4185-98a7-b882c64b5ce5";

    /// <summary>Seen on the test PC: two rules that blocked attacks only watched them after this button.</summary>
    [Fact]
    public async Task AuditRules_NeverTouchARuleThatIsAlreadyOn()
    {
        if (!OperatingSystem.IsWindows()) return;
        var added = await RunAuditScriptAsync($"@('{Mail.ToUpperInvariant()}','{Office}','{Drivers}')", "@(1,6,0)");
        Assert.DoesNotContain(Mail, added, StringComparison.OrdinalIgnoreCase); // blocks
        Assert.DoesNotContain(Office, added, StringComparison.OrdinalIgnoreCase); // warns
        Assert.Contains(Drivers, added, StringComparison.OrdinalIgnoreCase); // was off
        Assert.Contains("ADDED 6 AuditMode", added, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AuditRules_AreAllAdded_WhenNoneIsSet()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Contains("ADDED 8 AuditMode", await RunAuditScriptAsync("$null", "$null"), StringComparison.Ordinal);
    }

    /// <summary>Value 1 is also written into the firmware. Windows 11 22H2 and later know value 2, which can be switched off again.</summary>
    [Theory]
    [InlineData(19045, 1)]
    [InlineData(22000, 1)]
    [InlineData(22621, 2)]
    [InlineData(26200, 2)]
    public void SignInProtection_UsesTheValueThatCanBeUndone_WhereWindowsKnowsIt(int build, int value) => Assert.Equal(value, LsaProtection.ValueFor(build));

    [Fact]
    public void SignInProtection_SaysWhetherItCanBeUndone()
    {
        Assert.Contains("Core isolation", LsaProtection.UndoNote(26200), StringComparison.Ordinal);
        Assert.Contains("firmware", LsaProtection.UndoNote(19045), StringComparison.Ordinal);
        Assert.Equal(LsaProtection.UndoNote(Environment.OSVersion.Version.Build), ActionConfirmationSpec.FromBrokerAction(BrokerActionId.EnableLsaRunAsPpl, null, "x").UndoNote);
    }

    /// <summary>Runs the real script with stand-ins for Defender's two commands, so nothing on this PC changes.</summary>
    private static async Task<string> RunAuditScriptAsync(string ids, string modes)
    {
        var standIns =
            $"function Get-MpPreference {{ [CmdletBinding()] param() [pscustomobject]@{{ AttackSurfaceReductionRules_Ids = {ids}; AttackSurfaceReductionRules_Actions = {modes} }} }}; " +
            "function Add-MpPreference { [CmdletBinding()] param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions) " +
            "Write-Output \"ADDED $(@($AttackSurfaceReductionRules_Ids).Count) $(@($AttackSurfaceReductionRules_Actions | Select-Object -Unique)) $AttackSurfaceReductionRules_Ids\" }; ";
        using var process = Process.Start(new ProcessStartInfo("powershell.exe", ["-NoProfile", "-Command", standIns + BrokerScripts.AuditAttackRules]) { RedirectStandardOutput = true, CreateNoWindow = true })!;
        var output = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.Equal(0, process.ExitCode);
        return output;
    }
}
