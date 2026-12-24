using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using Xunit;

namespace LocalGuard.Tests;

public sealed class LeftoverRulesTests
{
    private const string Sys = @"C:\Windows\System32";

    private static RemovableApp App(string name, string maker = "", string? folder = null) => new(name, name, "1.0", maker, folder, null, true);

    // ---- the command an installer wrote down ----

    [WindowsTheory]
    [InlineData("MsiExec.exe /I{11111111-2222-3333-4444-555555555555}", @"C:\Windows\System32\msiexec.exe", "/X{11111111-2222-3333-4444-555555555555}")]
    [InlineData("\"C:\\Windows\\System32\\msiexec.exe\" /X {11111111-2222-3333-4444-555555555555}", @"C:\Windows\System32\msiexec.exe", "/X{11111111-2222-3333-4444-555555555555}")]
    [InlineData("\"C:\\Program Files\\Acme\\unins000.exe\"", @"C:\Program Files\Acme\unins000.exe", "")]
    [InlineData("\"C:\\Program Files\\Acme\\unins000.exe\" /mode=x \"a b\"", @"C:\Program Files\Acme\unins000.exe", "/mode=x \"a b\"")]
    [InlineData(@"C:\Program Files\Acme\unins000.exe /x", @"C:\Program Files\Acme\unins000.exe", "/x")]
    public void PlainCommands_AreRead(string text, string program, string arguments) =>
        Assert.Equal(new ProgramCommand(program, arguments), ProgramCommand.Parse(text, Sys, f => f == @"C:\Program Files\Acme\unins000.exe"));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("\"C:\\Windows\\System32\\cmd.exe\" /c del C:\\x")]
    [InlineData("powershell.exe -File C:\\x.ps1")]
    [InlineData("\"C:\\Windows\\System32\\rundll32.exe\" setup.dll,Remove")]
    [InlineData("\"\\\\server\\share\\un.exe\"")]
    [InlineData("\"C:\\Acme\\un.bat\"")]
    [InlineData("un.exe /x")]
    [InlineData("msiexec.exe /i C:\\evil.msi")]
    [InlineData("\"C:\\Windows\\System32\\msiexec.exe\" /i C:\\evil.msi")]
    public void AnythingElse_IsRefused(string? text) => Assert.Null(ProgramCommand.Parse(text, Sys, _ => true));

    [WindowsFact]
    public void UnquotedPath_NeverStopsAtAWrongProgram()
    {
        // The classic trick: C:\Program.exe would be started instead of the real one
        var command = ProgramCommand.Parse(@"C:\Program Files\Acme\un.exe /x", Sys, f => f is @"C:\Program.exe" or @"C:\Program Files\Acme\un.exe");
        Assert.Equal(@"C:\Program Files\Acme\un.exe", command!.Program);
    }

    [Fact]
    public void MissingUninstaller_IsRefused() => Assert.Null(ProgramCommand.Parse("\"C:\\Program Files\\Acme\\un.exe\"", Sys, _ => false));

    // ---- which names belong to the app ----

    [WindowsTheory]
    [InlineData("Acme Paint", true)]
    [InlineData("acme-paint", true)]
    [InlineData("Acme Paint 4.2", true)]
    [InlineData("Paint", false)] // only inside the maker's folder
    [InlineData("Acme", false)]
    [InlineData("Acme Paint Studio", false)]
    [InlineData("Acme Pain", false)]
    public void InASharedPlace_OnlyTheFullNameCounts(string folder, bool expected) =>
        Assert.Equal(expected, new LeftoverNames(App("Acme Paint 4.2.1 (x64)", "Acme Inc."), []).IsApp($@"C:\Data\{folder}"));

    [WindowsFact]
    public void InTheMakersFolder_TheShortNameIsEnough()
    {
        var names = new LeftoverNames(App("Acme Paint", "Acme Inc."), []);
        Assert.True(names.IsMaker("Acme"));
        Assert.True(names.IsAppOfMaker(@"C:\Data\Acme\Paint"));
        Assert.False(names.IsAppOfMaker(@"C:\Data\Acme\Draw"));

        // WinSCP 6 keeps its settings in "Martin Prikryl\WinSCP 2". Only the maker's folder makes such a number safe to ignore.
        Assert.True(names.IsAppOfMaker(@"C:\Data\Acme\Paint 2"));
        Assert.False(names.IsApp(@"C:\Data\Acme Paint 2"));
        Assert.False(names.IsAppOfMaker(@"C:\Data\Acme\Paint2"));
        Assert.False(names.IsAppOfMaker(@"C:\Data\Acme\Paint 2 Pro"));
        Assert.False(new LeftoverNames(App("Acme Paint", "Acme Inc."), [App("Acme Paint 3", "Acme Inc.")]).IsAppOfMaker(@"C:\Data\Acme\Paint 3"));
    }

    [WindowsFact]
    public void TheProgramFolderName_IsUsedToo()
    {
        var names = new LeftoverNames(App("VLX media player", "VideoOrg", @"C:\Program Files\VideoOrg\VLX"), []);
        Assert.True(names.IsApp(@"C:\Data\vlx"));
        Assert.True(names.IsOwnInstallFolder(@"C:\Program Files\VideoOrg\VLX"));
    }

    [Theory]
    [InlineData("Acme Paint Pro", "Other", null)] // the longer name may share the folder
    [InlineData("Different", "Other", @"C:\Data\Acme Paint\plugins")] // lives inside
    [InlineData("Different", "Other", @"C:\Data")] // contains it
    [InlineData("Different", "Acme Paint", null)] // a maker with the same name
    public void WhatAnotherAppMayUse_IsLeftAlone(string name, string maker, string? folder) =>
        Assert.False(new LeftoverNames(App("Acme Paint", "Acme"), [App(name, maker, folder)]).IsApp(@"C:\Data\Acme Paint"));

    [Theory]
    [InlineData("Microsoft")]
    [InlineData("Windows Defender")]
    [InlineData("Common Files")]
    [InlineData("Packages")]
    [InlineData("LocalGuard")]
    public void SharedFolders_NeverBelongToAnApp(string folder)
    {
        var names = new LeftoverNames(App(folder, folder), []);
        Assert.False(names.IsApp($@"C:\Data\{folder}"));
        Assert.False(names.IsMaker(folder));
        Assert.False(names.IsOwnInstallFolder($@"C:\Program Files\{folder}"));
    }

    [WindowsTheory]
    [InlineData(@"C:\Games", false)] // an installer that wrote down the parent folder
    [InlineData(@"C:\Program Files\Acme Paint", true)]
    [InlineData(@"C:\Program Files\Acme Paint\bin", true)]
    [InlineData(@"C:\Users\someone\Documents", false)]
    public void RecordedInstallFolder_MustHaveTheAppsName(string folder, bool expected) =>
        Assert.Equal(expected, new LeftoverNames(App("Acme Paint", "Acme", folder), []).IsOwnInstallFolder(folder));

    [WindowsFact]
    public void RecordedInstallFolder_ThatIsNamedAfterAnotherApp_IsLeftAlone()
    {
        const string folder = @"C:\Program Files\Acme\Acme Center";
        var kit = App("Acme Center SDK", "Acme", folder);
        Assert.True(new LeftoverNames(kit, []).IsOwnInstallFolder(folder));
        Assert.False(new LeftoverNames(kit, [App("Acme Center", "Acme")]).IsOwnInstallFolder(folder));
    }

    // ---- what the administrator helper accepts ----

    private static readonly string[] Programs = [@"C:\Program Files", @"C:\Program Files (x86)"];

    [WindowsTheory]
    [InlineData(@"C:\Program Files\Acme Paint")]
    [InlineData(@"C:\Program Files (x86)\Acme\Paint")]
    public void ProgramFolder_IsAccepted(string path) => Assert.Null(ProgramFolderRules.FindProblem(path, Programs, [@"C:\Program Files\Other\other.exe"]));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"C:\Program Files")]
    [InlineData(@"C:\Program Files\")]
    [InlineData(@"C:\Program Files\Acme\")]
    [InlineData(@"C:\Program Files\Acme\Paint\bin")]
    [InlineData(@"C:\Program Files\..\Windows")]
    [InlineData(@"C:\Program Files\Acme\..\..\Windows")]
    [InlineData(@"C:\Program Files\Acme.")]
    [InlineData(@"C:\Program Files\Acme:stream")]
    [InlineData(@"C:\Program Files/Acme")]
    [InlineData(@"C:\Program Files\Common Files")]
    [InlineData(@"C:\Program Files\Common Files\Acme")]
    [InlineData(@"C:\Program Files\Windows Defender")]
    [InlineData(@"C:\Program Files\WindowsApps\Acme")]
    [InlineData(@"C:\Program Files\LocalGuard")]
    [InlineData(@"C:\Program Files\LocalGuard Removed\x")]
    [InlineData(@"C:\Program Files Extra\Acme")]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"\\server\Program Files\Acme")]
    [InlineData(@"Acme")]
    public void EverythingElse_IsRefused(string? path) => Assert.NotNull(ProgramFolderRules.FindProblem(path, Programs, []));

    [Theory]
    [InlineData(@"C:\Program Files\Acme\Paint")]
    [InlineData(@"C:\Program Files\Acme\Paint\service.exe")]
    [InlineData(@"C:\Program Files\Acme")]
    public void FolderInUse_IsRefused(string used) => Assert.NotNull(ProgramFolderRules.FindProblem(@"C:\Program Files\Acme\Paint", Programs, [used]));

    [Theory]
    [InlineData("0123456789abcdef0123456789abcdef", true)]
    [InlineData("0123456789ABCDEF0123456789ABCDEF", false)]
    [InlineData("..", false)]
    [InlineData(@"0123456789abcdef0123456789abcde\", false)]
    [InlineData(null, false)]
    public void Ids_AreOnlyHexDigits(string? id, bool expected) => Assert.Equal(expected, SetAsideStore.IsId(id));
}
