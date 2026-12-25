using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What only Windows can change opens in Windows with one click, instead of being described step by step.</summary>
public sealed class OpenInWindowsTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static SecurityCheckResult Check(string id, HealthStatus status = HealthStatus.AttentionRequired) => new() { Id = id, Title = id, Status = status, PlainSummary = "It is off.", RecommendedActionText = "Long text." };

    [Theory]
    [InlineData("defender.realtime", "windowsdefender://threat")]
    [InlineData("defender.tamper", "windowsdefender://threatsettings")]
    [InlineData("defender.exclusions", "windowsdefender://threatsettings")]
    [InlineData("uac", "UserAccountControlSettings.exe")]
    [InlineData("smartscreen", "windowsdefender://appbrowser")]
    [InlineData("bitlocker", "ms-settings:deviceencryption")]
    [InlineData("hvci", "windowsdefender://coreisolation")]
    [InlineData("windowsupdate.health", "ms-settings:windowsupdate")]
    [InlineData("rdp", "ms-settings:remotedesktop")]
    [InlineData("exploit.protection", "windowsdefender://exploitprotection")]
    [InlineData("accounts.builtin", "compmgmt.msc")]
    [InlineData("signin.automatic", "Netplwiz.exe")]
    public void AProblemThatWindowsSolves_KnowsItsPage(string check, string address)
    {
        var item = Assert.Single(TodoList.Build(new DeviceScanSnapshot { SecurityPosture = new SecurityPosture { Checks = [Check(check)] } }, null).Items, i => i.Id == $"security.{check}");
        Assert.Equal(address, item.InWindows!.Page.Address);
        Assert.NotEmpty(item.InWindows.Steps);
        Assert.True(item.InWindows.Steps.Count <= item.Steps.Count);
        Assert.DoesNotContain(item.InWindows.Steps, s => s.StartsWith("Click Start", StringComparison.Ordinal) || s.StartsWith("Press the Windows key", StringComparison.Ordinal));
    }

    [Fact]
    public void ASettingOutsideWindows_HasNoPage()
    {
        var item = Assert.Single(TodoList.Build(new DeviceScanSnapshot { SecurityPosture = new SecurityPosture { Checks = [Check("secureboot")] } }, null).Items, i => i.Id == "security.secureboot");
        Assert.Null(item.InWindows);
    }

    [Fact]
    public void ThePageOfAProblem_OpensWindows_AndShowsOnlyWhatIsLeftToDo()
    {
        List<string> did = [];
        var home = HomePagesTests.Make(did);
        home.Show(HomePagesTests.Troubled(), null);
        var page = home.Build("home/security.uac")!;
        Assert.Single(page.Buttons, b => b.Text == ButtonNames.OpenInWindows).Command.Execute(null);
        Assert.Equal(["windows UserAccountControlSettings.exe"], did);
        Assert.Equal("Move the slider to the second mark from the top.", page.Groups[0].Visible.First().Title);
    }

    [Fact]
    public void ThePageOfACheck_OffersTheSame()
    {
        _stage.Show(new DeviceScanSnapshot { SecurityPosture = new SecurityPosture { Checks = [Check("hvci"), Check("uac", HealthStatus.Healthy)] } });
        var page = _stage.At("security/check/hvci");
        page.Button(ButtonNames.OpenInWindows)!.Command.Execute(null);
        Assert.Equal(["windows windowsdefender://coreisolation"], _stage.Did);
        Assert.DoesNotContain(page.Groups.SelectMany(g => g.Visible), r => r.Title == "Long text.");
        Assert.Null(_stage.At("security/check/uac").Button(ButtonNames.OpenInWindows)); // nothing to do there
    }

    [Fact]
    public void TheListOfAddresses_IsFixed_AndRunsNoOtherProgram()
    {
        Assert.All(WindowsPages.All, p => Assert.Matches("^(ms-settings:[a-z]+(-[a-z]+)?|windowsdefender://[a-z]+|[A-Za-z]+\\.(exe|msc))$", p.Address));
        Assert.Equal(WindowsPages.All.Count, WindowsPages.All.Select(p => p.Address).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.False(typeof(WindowsPage).GetConstructors().Length > 0, "Nobody else may make up an address.");
    }

    [Fact]
    public void EveryProgramOfTheList_IsPartOfWindows()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var windows = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        if (windows?.GetValue("InstallationType") is not "Client") return; // Windows Server has no System Restore
        Assert.All(WindowsPages.All.Where(p => p.IsProgram), p => Assert.True(File.Exists(Path.Combine(Environment.SystemDirectory, p.Address)), p.Address));
    }
}
