using LocalGuard.Core.Models;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The security page may neither calm nor alarm without a reason.</summary>
public sealed class PostureTruthTests
{
    private const string SystemFolder = @"C:\Windows\System32";
    private static readonly DefenderState On = new(true, true, 0, "1.2");
    private static readonly DefenderState Off = new(false, false, 0, "1.2");
    private static readonly SecurityProduct Defender = new("Windows Defender", false, false);

    [Theory]
    [InlineData(0x61100, true, false)]
    [InlineData(0x41010, true, true)]
    [InlineData(0x60100, false, false)]
    [InlineData(0x62100, false, false)]
    public void Product_state_is_decoded(int state, bool isOn, bool isOutdated)
    {
        var product = SecurityProduct.FromState("Example", (uint)state);
        Assert.Equal((isOn, isOutdated), (product.IsOn, product.IsOutdated));
    }

    [Fact]
    public void Another_antivirus_that_is_on_is_no_alarm()
    {
        Assert.Equal(HealthStatus.Healthy, DefenderState.Describe([new("Example AV", true, false)], Off).Status);
        Assert.Equal(HealthStatus.AttentionRequired, DefenderState.Describe([new("Example AV", true, true), Defender], Off).Status);
    }

    [Fact]
    public void No_antivirus_is_an_alarm_even_when_an_expired_one_is_listed() =>
        Assert.Equal(HealthStatus.Critical, DefenderState.Describe([new("Expired AV", false, true), Defender], Off).Status);

    [Fact]
    public void Silence_is_not_called_off_or_fine()
    {
        Assert.Equal(HealthStatus.Unknown, DefenderState.Describe(null, null).Status);
        Assert.Equal(HealthStatus.Unknown, DefenderState.Describe([], new(null, null, null, "")).Status);
        Assert.Equal(HealthStatus.Unknown, DefenderState.Describe([], On with { AgeInDays = null }).Status);
    }

    [Theory]
    [InlineData(3, HealthStatus.Healthy)]
    [InlineData(4, HealthStatus.AttentionRequired)]
    [InlineData(65535, HealthStatus.AttentionRequired)]
    public void Old_threat_list_is_named(int days, HealthStatus expected)
    {
        var check = DefenderState.Describe([], On with { AgeInDays = days });
        Assert.Equal(expected, check.Status);
        Assert.DoesNotContain("65535 days", check.PlainSummary, StringComparison.Ordinal);
    }

    [Fact]
    public void Exploit_protection_that_somebody_switched_off_is_not_called_hardened()
    {
        var options = new byte[24];
        options[5] = 0x02; // control flow guard always off
        var posture = new SecurityPosture();
        Assert.Equal(HealthStatus.AttentionRequired, ExploitProtection.Describe(options, posture).Status);
        Assert.False(posture.ExploitProtectionEnabled);
        options[5] = 0x01;
        Assert.Equal(HealthStatus.Healthy, ExploitProtection.Describe(options, posture).Status);
        Assert.Equal(HealthStatus.Healthy, ExploitProtection.Describe(null, posture).Status);
    }

    [WindowsTheory]
    [InlineData(@"rundll32.exe C:\Example\part.dll,Start", @"C:\Example\part.dll")]
    [InlineData(@"C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL", @"C:\Windows\System32\shell32.dll")]
    [InlineData(@"cmd /c ""C:\My Tools\start.bat""", @"C:\My Tools\start.bat")]
    [InlineData(@"C:\Program Files\App One\app.exe --minimized", @"C:\Program Files\App One\app.exe")]
    [InlineData(@"C:\Tools\run.bat C:\Tools\other.exe", @"C:\Tools\run.bat")]
    [InlineData(@"\SystemRoot\System32\svchost.exe -k x", @"C:\Windows\System32\svchost.exe")]
    public void The_file_that_really_runs_is_checked(string command, string expected)
    {
        var asked = new List<string>();
        StartCommand.Verify(command, SystemFolder, path => { asked.Add(path); return (true, "Example"); });
        Assert.Equal([expected], asked);
    }

    // Harmless on purpose: with real attack commands in it, Microsoft Defender blocks this file
    [WindowsTheory]
    [InlineData("powershell -Command Get-Date")]
    [InlineData("rundll32 https://example.com/part.dll")]
    [InlineData("msiexec /x {00000000-0000-0000-0000-000000000000}")]
    [InlineData("cmd.exe /c powershell.exe -Command Get-Date")]
    public void A_launcher_does_not_lend_its_signature(string command) =>
        Assert.Equal((null, null), StartCommand.Verify(command, SystemFolder, _ => (true, "Microsoft Windows")));

    [WindowsTheory]
    [InlineData(@"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", "AutodialDLL", @"C:\Other\rasadhlp.dll")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"C:\Other\System32\userinit.exe")]
    [InlineData(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug", "Debugger", "powershell -Command Get-Date")]
    public void A_good_name_in_the_wrong_place_is_reported(string path, string name, string value) =>
        Assert.True(Assert.Single(Read(new FakeRegistry().Set(RegistryArea.Machine, path, name, value))).IsUnusual);

    [Fact]
    public void A_service_part_in_the_windows_folder_is_checked_too()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\Odd", "ImagePath", @"C:\Windows\System32\svchost.exe -k odd")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\Odd", "ServiceDll", @"C:\Windows\System32\odd.dll");
        Assert.Empty(Read(registry));
        Assert.Equal("Odd", Assert.Single(Read(registry, "Example Corp")).Name, ignoreCase: true);
    }

    [WindowsFact]
    public void The_normal_desktop_with_its_full_path_is_fine() =>
        Assert.Empty(Read(new FakeRegistry().Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", @"C:\WINDOWS\Explorer.exe")));

    private static List<StartupEntry> Read(FakeRegistry registry, string otherPublisher = "Microsoft Windows") =>
        new StartupPlaces(registry, path => (true, path.EndsWith("odd.dll", StringComparison.Ordinal) ? otherPublisher : "Microsoft Windows"), SystemFolder).Read();
}
