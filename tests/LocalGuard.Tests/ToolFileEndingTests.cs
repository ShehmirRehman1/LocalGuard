using System.Reflection;
using LocalGuard.Core.Abstractions;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// The same tool ends differently from one installer to the next: pnpm is pnpm.cmd from npm and pnpm.exe from WinGet, Composer is composer.bat
/// from its own setup and composer.cmd from Scoop. A name with a fixed ending finds only one of them, and the source seems not to be there.
/// </summary>
public sealed class ToolFileEndingTests
{
    // code.cmd is meant: the program Code.exe would open a window. wsl.exe belongs to Windows and has only this name.
    private static readonly string[] MeantAsTheyAre = ["code.cmd", "wsl.exe"];

    [Fact]
    public void Sources_AreFoundWithEveryEnding()
    {
        var command = typeof(BasePackageAdapter).GetProperty("CliCommandName", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var names = typeof(BasePackageAdapter).Assembly.GetTypes()
            .Where(t => !t.IsAbstract && t.IsSubclassOf(typeof(BasePackageAdapter)))
            .Select(t => command.GetValue(Activator.CreateInstance(t, [null])) as string)
            .OfType<string>().Except(MeantAsTheyAre).ToList();

        Assert.Contains(names, n => n.StartsWith("pnpm", StringComparison.Ordinal));
        Assert.DoesNotContain(names, Path.HasExtension);
    }

    [Theory]
    [InlineData("npm")]
    [InlineData("pnpm")]
    [InlineData("scoop")]
    public void SetupLists_UseEveryEnding(string source) => Assert.Equal(source, SetupInstaller.CommandFor(source, "example").File);

    [Fact]
    public void Cleaning_UsesEveryEnding() => Assert.DoesNotContain(CachePlaces.Find(new UserFolders("p", "l", "r", "t")).Select(p => p.Tool?.Command).OfType<string>(), Path.HasExtension);
}
