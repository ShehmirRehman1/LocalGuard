using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Seen live: many installers do not say where they put the app, and then no check that needs the folder ran.</summary>
public sealed class AppFoldersTests
{
    private const string Code = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}";
    private const string Packed = "87654321CBA90FED21436587A9CBED0F"; // the same code as Windows Installer writes it
    private const string Files = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Components";
    private const string Entry = $@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{Code}";

    private static FakeRegistry Placed(params string[] files)
    {
        var registry = new FakeRegistry().Set(RegistryArea.Machine, $@"{Files}\OTHER", "00000000000000000000000000000000", @"C:\Program Files\Other\other.exe");
        foreach (var (file, i) in files.Select((f, i) => (f, i))) registry.Set(RegistryArea.Machine, $@"{Files}\C{i}", Packed, file);
        return registry;
    }

    [Theory]
    [InlineData(@"C:\Program Files\Acme", @"C:\Program Files\Acme\acme.exe", @"C:\Program Files\Acme\help.txt")]
    [InlineData(@"C:\Program Files\Acme", @"C:\Program Files\Acme\acme.exe", @"C:\Program Files\Acme\tools\helper.exe")]
    [InlineData(@"C:\Program Files\Acme", @"C:\Program Files\Acme\acme.exe", @"C:\Windows\System32\acme-service.exe")]
    [InlineData(@"C:\Program Files\Acme", @"C?\Program Files\Acme\acme.exe")] // how Windows Installer marks a shared file
    [InlineData(null, @"C:\Program Files\Acme\acme.exe", @"C:\Program Files\Else\else.exe")] // two places: not clear
    [InlineData(null, @"C:\Program Files\Acme\help.txt", @"02:\SOFTWARE\Acme\Path")]
    [InlineData(null, @"C:\Windows\System32\acme.exe")]
    [InlineData(null)]
    public void Windows_Installer_knows_where_it_put_the_programs(string? expected, params string[] files)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, AppFolders.FromWindowsInstaller(Placed(files), [Code, "Some App_is1"]).GetValueOrDefault(Code));
    }

    [Theory]
    [InlineData(@"C:\Program Files\Acme\acme.exe", @"C:\Program Files\Acme")]
    [InlineData("\"C:\\Program Files\\Acme\\acme.exe\",0", @"C:\Program Files\Acme")]
    [InlineData(@"C:\Program Files\Acme\acme.ico", null)]
    [InlineData(@"C:\ProgramData\Package Cache\{1}\setup.exe,0", null)] // the installer, not the app
    [InlineData(@"C:\Windows\Installer\{1}\icon.exe", null)]
    [InlineData(@"C:\Program Files\acme.exe", null)]
    [InlineData(null, null)]
    public void The_icon_says_where_the_program_is(string? icon, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, AppFolders.FromIcon(icon));
    }

    [Fact]
    public async Task A_signed_app_from_Windows_Installer_can_be_updated_from_its_maker()
    {
        if (!OperatingSystem.IsWindows()) return;
        var dir = Directory.CreateTempSubdirectory("lg-folder-");
        try
        {
            var program = Path.Combine(dir.CreateSubdirectory("Acme").FullName, "acme.exe");
            await File.WriteAllTextAsync(program, "x", TestContext.Current.CancellationToken);
            var registry = Placed(program).Set(RegistryArea.Machine, Entry, "DisplayName", "Acme Paint").Set(RegistryArea.Machine, Entry, "Publisher", "Acme Inc.").Set(RegistryArea.Machine, Entry, "DisplayVersion", "1.0");
            using var service = new MakerUpdateService(new LocalGuardDb(Path.Combine(dir.FullName, "t.db")), NullLocalGuardLogger.Instance, registry, _ => (true, "Acme Inc."), null, dir.FullName, null);

            Assert.Equal("Acme Inc.", (await service.CheckAsync(new MakerUpdate { Name = "Acme Paint", Publisher = "Acme Inc." })).Signer);
            Assert.Equal(Path.GetDirectoryName(program), Assert.Single(InstalledPrograms.ReadWithFolders(registry)).InstallFolder);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
