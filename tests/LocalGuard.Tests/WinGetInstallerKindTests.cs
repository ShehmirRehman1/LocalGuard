using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// WinGet lists the newest version of an app even when it then refuses it, because it comes with another kind of installer.
/// Seen with Audacity 3.7.5: WinGet lists 4.0.2, and installs 3.7.9.
/// </summary>
public sealed class WinGetInstallerKindTests
{
    private static readonly Dictionary<string, string> Audacity = new(StringComparer.Ordinal)
    {
        ["4.0.2"] = "wix", ["4.0.1"] = "wix", ["3.7.9"] = "inno", ["3.7.8"] = "inno", ["3.7.5"] = "inno"
    };

    [Fact]
    public async Task TheNewestVersionThatFits_IsOffered_AndTheNewerOneIsNamed()
    {
        var item = await Correct("3.7.5", "4.0.2", Audacity);
        Assert.Equal(("3.7.9", "4.0.2", false), (item.AvailableVersion, item.FreshInstallVersion, item.NeedsFreshInstall));
    }

    [Fact]
    public async Task WhenNothingNewerFits_TheUpdateNeedsAFreshInstall()
    {
        var item = await Correct("3.7.9", "4.0.2", Audacity);
        Assert.Equal(("4.0.2", "4.0.2", true), (item.AvailableVersion, item.FreshInstallVersion, item.NeedsFreshInstall));
    }

    [Theory]
    [InlineData("msi", "wix")] // both are Windows Installer packages
    [InlineData("exe", "nullsoft")]
    [InlineData("burn", "inno")]
    [InlineData("portable (zip)", "portable")]
    [InlineData("something new", "wix")] // not known is no reason to hold an update back
    [InlineData("wix", "something new")]
    public async Task InstallersThatFit_LeaveTheUpdateAlone(string installed, string newest)
    {
        var item = await Correct("1.0", "2.0", new Dictionary<string, string>(StringComparer.Ordinal) { ["2.0"] = newest, ["1.0"] = installed });
        Assert.Equal(("2.0", null), (item.AvailableVersion, item.FreshInstallVersion));
    }

    [Fact]
    public async Task ASecondInstallerOfTheOldKind_IsFoundToo() =>
        Assert.Null((await Correct("1.0", "2.0", new Dictionary<string, string>(StringComparer.Ordinal) { ["2.0"] = "wix,inno", ["1.0"] = "exe" })).FreshInstallVersion);

    [Theory]
    [InlineData("Unknown")]
    [InlineData("< 3.14.7")]
    [InlineData("1.5")] // not at the source any more
    public async Task AnInstalledVersionThatWinGetDoesNotKnow_LeavesTheUpdateAlone(string installed) =>
        Assert.Null((await Correct(installed, "4.0.2", Audacity)).FreshInstallVersion);

    [Fact]
    public async Task NoAnswerFromWinGet_LeavesTheUpdateAlone()
    {
        var item = new PendingUpdateItem { Id = "Example.App", CurrentVersion = "3.7.5", AvailableVersion = "4.0.2" };
        await new WinGetInstallerKinds((_, _, _) => Task.FromResult(new ProcessRunResult(false, -1, string.Empty, string.Empty, true))).CorrectAsync([item], CancellationToken.None);
        Assert.Equal(("4.0.2", null), (item.AvailableVersion, item.FreshInstallVersion));
    }

    [Fact]
    public void AnUpdateThatIsAlwaysRefused_IsNeverRunByItself_AndSaysWhatToDo()
    {
        var update = new PendingUpdateItem { Id = "Example.App", Name = "Example", Source = "WinGet", CurrentVersion = "3.7.9", AvailableVersion = "4.0.2", FreshInstallVersion = "4.0.2" };
        var item = Assert.Single(UpdatePlanner.BuildPlan(new DeviceScanSnapshot { Updates = new UpdateSummary { PendingUpdates = [update] } }, MaintenanceProfile.Balanced).Items);

        Assert.Equal(PlanItemDisposition.NeedsFreshInstall, item.Disposition);
        Assert.Contains("Uninstall", item.Reason, StringComparison.Ordinal);
        Assert.Contains("different kind of installer", InstallerExitCodes.Explain(unchecked((int)0x8A15008E)), StringComparison.Ordinal);
    }

    private static async Task<PendingUpdateItem> Correct(string installed, string newest, Dictionary<string, string> kinds)
    {
        var item = new PendingUpdateItem { Id = "Example.App", CurrentVersion = installed, AvailableVersion = newest };
        await new WinGetInstallerKinds((args, _, _) => Task.FromResult(Show(args, newest, kinds))).CorrectAsync([item], CancellationToken.None);
        return item;
    }

    // Answers like the real program, with German titles, because WinGet translates them
    private static ProcessRunResult Show(IReadOnlyList<string> args, string newest, Dictionary<string, string> kinds)
    {
        Assert.Equal(["show", "--id", "Example.App", "--exact"], args.Take(4));
        if (args.Contains("--versions")) return Answer(0, "Gefunden Example [Example.App]\nVersion\n-------\n" + string.Join('\n', kinds.Keys));
        if (!kinds.TryGetValue(After("--version") ?? newest, out var all)) return Answer(unchecked((int)0x8A150017), "Keine Version gefunden");

        var wanted = After("--installer-type");
        var kind = all.Split(',').FirstOrDefault(k => wanted is null || k == wanted);
        return Answer(0, $"Version: 1\nBeschreibung:\n  Unterstützt: exe\nInstallationsprogramm:\n{(kind is null ? "  Kein anwendbares Installationsprogramm" : $"  Installertyp: {kind}\n  SHA256: 00")}");

        string? After(string name) => args.SkipWhile(a => a != name).Skip(1).FirstOrDefault();
        static ProcessRunResult Answer(int code, string text) => new(true, code, text, string.Empty, false);
    }
}
