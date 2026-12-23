using System.Text;
using LocalGuard.Core.Coverage;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Seen live: WinGet crashed once, and "0 updates" with exit code 0 was all that LocalGuard said.</summary>
public sealed class MissingAnswerTests
{
    private const int InternalError = unchecked((int)0x8A150001);

    [Theory]
    [InlineData("list --id Some.App", InternalError, 0, 2, 0)]
    [InlineData("upgrade --source winget --include-unknown", InternalError, 0, 2, 0)] // without an app it only lists
    [InlineData("show --id Some.App", InternalError, InternalError, 2, InternalError)]
    [InlineData("list --id Some.App", 1, 0, 1, 1)] // any other error is an answer
    [InlineData("list --id Some.App", 0, 1, 1, 0)]
    [InlineData("upgrade --id Some.App --exact", InternalError, 0, 1, InternalError)] // a change is never run twice
    [InlineData("install --id Some.App", InternalError, 0, 1, InternalError)]
    [InlineData("uninstall --id Some.App", InternalError, 0, 1, InternalError)]
    public async Task WinGet_is_asked_once_more_after_its_own_crash_but_only_for_reading(string command, int first, int second, int runs, int expected)
    {
        var count = 0;
        var result = await WinGetCommand.RunAsync(command.Split(' '), _ => Task.FromResult(new ProcessRunResult(true, ++count == 1 ? first : second, string.Empty, string.Empty, false)), TimeSpan.Zero, CancellationToken.None);

        Assert.Equal((runs, expected), (count, result.ExitCode));
    }

    [Fact]
    public void A_package_manager_without_an_answer_is_named()
    {
        var coverage = new ScanCoverage
        {
            Checks =
            [
                Check("updates.manager.WinGet", CheckOutcome.CouldNotCheck), Check("updates.manager.npm", CheckOutcome.CouldNotCheck), Check("updates.manager.pip", CheckOutcome.NotApplicable),
                Check("updates.manager.Scoop", CheckOutcome.InfoOnly), Check("software.manager.WinGet", CheckOutcome.CouldNotCheck)
            ]
        };

        Assert.Equal(["updates.manager.WinGet", "updates.manager.npm"], coverage.UpdateSourcesWithoutAnswer([]).Select(c => c.Id));
        Assert.Equal(["updates.manager.WinGet"], coverage.UpdateSourcesWithoutAnswer(["winget"]).Select(c => c.Id));
        Assert.Empty(coverage.UpdateSourcesWithoutAnswer(["scoop"]));
    }

    [Theory]
    [InlineData(@"Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\0x!PythonRedirector\0C:\Program Files\WindowsApps\x\AppInstallerPythonRedirector.exe\00", true)]
    [InlineData(@"Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\0x!winget\0C:\Program Files\WindowsApps\x\winget.exe\00", false)]
    [InlineData(@"PythonSoftwareFoundation.Python.3.13_qbz5n2kfra8p0\0x!Python\0C:\Program Files\WindowsApps\x\python3.13.exe\00", false)]
    [InlineData("", false)]
    public void The_advert_for_Python_is_no_Python(string link, bool expected) => Assert.Equal(expected, StorePlaceholder.PointsToStore(Encoding.Unicode.GetBytes(link.Replace(@"\0", "\0", StringComparison.Ordinal))));

    private static CheckRecord Check(string id, CheckOutcome outcome) => new() { Id = id, Outcome = outcome };
}
