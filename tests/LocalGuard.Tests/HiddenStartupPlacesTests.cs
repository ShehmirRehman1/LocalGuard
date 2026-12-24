using LocalGuard.Core.Models;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class HiddenStartupPlacesTests
{
    private const string NtVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string Current = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Control = @"SYSTEM\CurrentControlSet\Control";
    private const string Classes = @"SOFTWARE\Classes\CLSID";
    private const string Part = "{11111111-2222-3333-4444-555555555555}";
    private const string SystemFolder = @"C:\Windows\System32";

    // Files of Windows are Microsoft's; everything else is signed by an example company
    private static (bool? IsSigned, string? Publisher) Verify(string path) =>
        path.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) ? (true, "Microsoft Windows") : (true, "Example Corp");

    private static List<StartupEntry> Read(FakeRegistry registry, Func<string, (bool? IsSigned, string? Publisher)>? verify = null) =>
        new StartupPlaces(registry, verify ?? Verify, SystemFolder).Read();

    [Theory]
    [InlineData(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", "AutodialDLL")]
    [InlineData(RegistryArea.Machine, Control + @"\BootVerificationProgram", "ImagePath")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon", "mpnotify")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon", "GinaDLL")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon", "AppSetup")]
    [InlineData(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "Debugger")]
    [InlineData(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "ReflectDebugger")]
    [InlineData(RegistryArea.Machine, Control + @"\Terminal Server\WinStations\RDP-Tcp", "InitialProgram")]
    [InlineData(RegistryArea.Machine, Control + @"\Terminal Server\Wds\rdpwd", "StartupPrograms")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\AeDebug", "Debugger")]
    [InlineData(RegistryArea.User, @"Software\Microsoft\Office test\Special\Perf", "")]
    [InlineData(RegistryArea.User, @"Software\Microsoft\HtmlHelp Author", "location")]
    [InlineData(RegistryArea.User, "Environment", "COR_PROFILER_PATH")]
    [InlineData(RegistryArea.Machine, Control + @"\Session Manager\Environment", "DOTNET_STARTUP_HOOKS")]
    [InlineData(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\Example", "DllName")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\AppCompatFlags\TelemetryController\Example", "Command")]
    [InlineData(RegistryArea.Machine, NtVersion + @"\Winlogon\GPExtensions\" + Part, "DllName")]
    [InlineData(RegistryArea.Machine, Current + @"\Group Policy\Scripts\Startup\0\0", "Script")]
    public void AddedProgram_IsReportedAsUnusual(RegistryArea area, string path, string name)
    {
        var entry = Assert.Single(Read(new FakeRegistry().Set(area, path, name, @"C:\Example\added.dll")));

        Assert.True(entry.IsUnusual);
        Assert.False(string.IsNullOrWhiteSpace(entry.WhyUnusual));
        Assert.False(string.IsNullOrWhiteSpace(entry.Name));
        Assert.Equal(@"C:\Example\added.dll", entry.Command);
    }

    [WindowsFact]
    public void OrdinaryWindowsValues_AreNotListed()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", "AutodialDLL", @"C:\Windows\System32\rasadhlp.dll")
            .Set(RegistryArea.Machine, Control + @"\Terminal Server\Wds\rdpwd", "StartupPrograms", "rdpclip")
            .Set(RegistryArea.Machine, NtVersion + @"\AppCompatFlags\TelemetryController\Appraiser", "Command", "DoScheduledTelemetryRun")
            .Set(RegistryArea.Machine, NtVersion + @"\Drivers32", "midimapper", "midimap.dll")
            .Set(RegistryArea.Machine, Control + @"\Print\Environments\Windows x64\Print Processors\winprint", "Driver", "winprint.dll")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient", "DllName", @"%systemroot%\system32\w32time.dll");

        Assert.Empty(Read(registry));
    }

    [Fact]
    public void PasswordReader_IsReported_WithTheNameOfTheProvider()
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, Control + @"\NetworkProvider\Order", "ProviderOrder", "RDPNP,Example")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\RDPNP\NetworkProvider", "ProviderPath", @"C:\Windows\System32\drprov.dll")
            .Set(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\Example\NetworkProvider", "ProviderPath", @"C:\Example\np.dll")
            .Set(RegistryArea.Machine, $@"{Current}\Authentication\Credential Providers\{Part}", "", "Example Sign-in")
            .Set(RegistryArea.Machine, $@"{Classes}\{Part}\InprocServer32", "", @"C:\Example\cp.dll");

        var entries = Read(registry);

        Assert.Equal(["Example", "Example Sign-in"], entries.Select(e => e.Name));
        Assert.All(entries, e => Assert.Contains("password", e.WhyUnusual, StringComparison.Ordinal));
    }

    [Fact]
    public void EntryWhoseFileIsGone_IsListedWithoutAlarm()
    {
        var registry = new FakeRegistry().Set(RegistryArea.Machine, NtVersion + @"\AeDebug", "Debugger", @"C:\Example\gone.exe");
        Assert.False(Assert.Single(Read(registry, p => p.Contains("gone", StringComparison.Ordinal) ? (null, null) : Verify(p))).IsUnusual);
    }

    [Theory]
    [InlineData(true, "Example Corp", true)]
    [InlineData(false, null, true)]
    [InlineData(true, "Microsoft Windows", false)]
    [InlineData(null, null, false)] // could not be read, so nothing is claimed
    public void SignInScreenProgram_MustBeMicrosofts(bool? isSigned, string? publisher, bool isReported)
    {
        var entries = Read(new FakeRegistry(), p => p.EndsWith("sethc.exe", StringComparison.OrdinalIgnoreCase) ? (isSigned, publisher) : Verify(p));
        Assert.Equal(isReported, entries.Exists(e => e is { Name: "sethc.exe", IsUnusual: true }));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\real.dll", @"C:\Example\fake.dll", true)]
    [InlineData(@"C:\Windows\System32\real.dll", @"C:\Windows\System32\other.dll", false)]
    [InlineData(@"C:\Other\one.dll", @"C:\Example\two.dll", false)]
    public void PartOfWindowsReplacedForOneAccount_IsReported(string real, string own, bool isReported)
    {
        var registry = new FakeRegistry()
            .Set(RegistryArea.Machine, $@"{Classes}\{Part}\InprocServer32", "", real)
            .Set(RegistryArea.User, $@"{Classes}\{Part}\InprocServer32", "", own);
        Assert.Equal(isReported, Read(registry).Exists(e => e.Location == "Replaces a part of Windows"));
    }

    [Fact]
    public void OfficeAddIn_IsListedOnce_AndOnlyWhenItStartsWithOffice()
    {
        const string addIns = @"Software\Microsoft\Office\Word\Addins";
        var registry = new FakeRegistry()
            .Set(RegistryArea.User, addIns + @"\Example.On", "LoadBehavior", 3)
            .Set(RegistryArea.User, addIns + @"\Example.On", "FriendlyName", "Example Add-in")
            .Set(RegistryArea.Machine, addIns + @"\Example.On", "LoadBehavior", 3)
            .Set(RegistryArea.Machine, addIns + @"\Example.On", "FriendlyName", "Example Add-in")
            .Set(RegistryArea.User, addIns + @"\Example.Off", "LoadBehavior", 2)
            .Set(RegistryArea.Machine, @"SOFTWARE\Classes\Example.On\CLSID", "", Part)
            .Set(RegistryArea.Machine, $@"{Classes}\{Part}\InprocServer32", "", @"C:\Example\addin.dll");

        var entry = Assert.Single(Read(registry));

        Assert.Equal(("Example Add-in", @"C:\Example\addin.dll", "Starts with Word"), (entry.Name, entry.Command, entry.Location));
        Assert.False(entry.IsUnusual);
    }

    [Fact]
    public void FilesSignedByMicrosoftsHardwareLab_CountAsOthers()
    {
        var registry = new FakeRegistry().Set(RegistryArea.Machine, NtVersion + @"\Drivers32", "msacm.example", @"C:\Example\codec.dll");
        Assert.Single(Read(registry, p => p.Contains("Example", StringComparison.Ordinal) ? (true, "Microsoft Windows Hardware Compatibility Publisher") : Verify(p)));
    }
}
