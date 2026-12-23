using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>"WingetInstallPackage exited with code -1978335226" told nobody what to do.</summary>
public sealed class PlainInstallerWordsTests
{
    [Theory]
    [InlineData(0x8A150006, "installer ended with an error")]
    [InlineData(0x8A150008, "download failed")]
    [InlineData(0x8A150010, "no version of it for this PC")]
    [InlineData(0x8A150011, "not the file the source promised")]
    [InlineData(0x8A150101, "is open")]
    [InlineData(0x8A150102, "Another installation is running")]
    [InlineData(0x8A150105, "not enough space")]
    [InlineData(0x8A15010C, "cancelled")]
    [InlineData(1618, "Another installation is running")]
    public void AKnownCode_IsSaidInWords_AndKeepsItsNumber(uint code, string words)
    {
        var (ok, summary) = ElevatedProcess.Judge(BrokerActionId.WingetInstallPackage, unchecked((int)code));
        Assert.False(ok);
        Assert.Contains(words, summary, StringComparison.Ordinal);
        Assert.Contains(code > 0xFFFF ? $"0x{code:X8}" : $"code {code}", summary, StringComparison.Ordinal); // for whoever helps
        Assert.DoesNotContain("WingetInstallPackage", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void AnUnknownCode_IsNotExplainedAway()
    {
        Assert.Null(InstallerExitCodes.Explain(1));
        Assert.Equal("The installer ended with code 1 and gave no reason that LocalGuard knows.", ElevatedProcess.Judge(BrokerActionId.ChocoUpgradePackage, 1).Summary);
    }

    [Fact]
    public void WithoutAdministratorRights_TheWordsAreTheSame() =>
        Assert.Contains("download failed", ProcessRunner.Describe(new ProcessRunResult(true, unchecked((int)0x8A150008), string.Empty, string.Empty, false)), StringComparison.Ordinal);

    /// <summary>The setup list named OneDrive as "to get by hand" right next to the OneDrive that WinGet installs.</summary>
    [Theory]
    [InlineData("Microsoft OneDrive", "Microsoft.OneDrive", true)]
    [InlineData("OneDrive", "Microsoft.OneDrive", false)] // could be from anyone
    [InlineData("Notepad", "Notepad++.Notepad++", false)]
    public void AnAppWhoseNameIsItsWholeWinGetName_IsCovered(string name, string id, bool covered)
    {
        InstalledApplication app = new() { Name = name, Source = "WindowsRegistry" }, other = new() { Name = id, PackageId = id, Source = "WinGet" };
        Assert.Equal(covered, UncoveredApps.IsCoveredElsewhere(app, [app, other]));
    }
}
