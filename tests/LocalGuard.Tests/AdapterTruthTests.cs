using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Found while every line of the readers of the package managers was read.</summary>
public sealed class AdapterTruthTests
{
    [Fact]
    public void Apps_that_WinGet_updates_only_on_request_are_not_left_out()
    {
        const string output =
            "Name       Id            Version Available Source\n" +
            "--------------------------------------------------\n" +
            "Git        Git.Git       2.48.0  2.49.0    winget\n" +
            "1 upgrades available.\n\n" +
            "The following packages have an upgrade available, but require explicit targeting for upgrade:\n" +
            "Name          Id                Version Available Source\n" +
            "---------------------------------------------------------\n" +
            "Example Chat  Example.Chat      1.0.9   1.1.0     winget\n";

        Assert.Equal([("Git.Git", "2.48.0", "2.49.0"), ("Example.Chat", "1.0.9", "1.1.0")], WinGetAdapter.ParseUpgradeTable(output).Select(i => (i.Id, i.CurrentVersion, i.AvailableVersion)));
    }

    [Fact]
    public void A_shortened_id_that_fits_two_apps_is_not_guessed()
    {
        const string output = "Tool       Vendor.LongToolName        1.0 winget\nTool Beta  Vendor.LongToolName.Beta   1.0 winget\n";

        Assert.Null(WinGetAdapter.ExtractMatchingIdFromList(output, "Vendor.LongTool"));
        Assert.Equal("Vendor.LongToolName.Beta", WinGetAdapter.ExtractMatchingIdFromList(output, "Vendor.LongToolName.B"));
    }

    [Fact]
    public void Packages_that_the_user_holds_back_are_named()
    {
        Assert.Contains("nodejs", ChocolateyAdapter.DescribeHeld("git|2.47.0|2.48.0|false\nnodejs|20.0.0|22.0.0|true\n"), StringComparison.Ordinal);
        Assert.Null(ChocolateyAdapter.DescribeHeld("git|2.47.0|2.48.0|false\n"));
    }

    [Fact]
    public void Chocolatey_ends_well_even_when_it_found_nothing()
    {
        Assert.True(ChocolateyAdapter.Lists("Git|2.48.0\n", "git"));
        Assert.False(ChocolateyAdapter.Lists("", "git"));
        Assert.False(ChocolateyAdapter.Lists("git.install|2.48.0\n", "git"));
    }

    private const string ScoopStatus =
        "Name  Installed Version Latest Version Missing Dependencies Info\n" +
        "----  ----------------- -------------- -------------------- ----\n" +
        "aria2 1.36.0            1.37.0\n" +
        "jq    1.6               1.7.1                               Held package\n";

    private static ScoopAdapter Scoop(string answer) => new(NullLocalGuardLogger.Instance, (_, _, _) => Task.FromResult(new ProcessRunResult(true, 0, answer, string.Empty, false)));

    [Fact]
    public async Task Scoop_names_what_the_user_holds_back()
    {
        var check = await Scoop(ScoopStatus).CheckOutdatedAsync([], TestContext.Current.CancellationToken);

        Assert.Equal("aria2", Assert.Single(check.PendingUpdates).Id);
        Assert.Contains("jq", check.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scoop_ends_well_even_when_the_app_is_gone()
    {
        const string list = "Installed apps:\n\nName Version Source\n---- ------- ------\njq   1.7.1   main\n";

        Assert.True(await Scoop(list).VerifySmokeAsync("jq", TestContext.Current.CancellationToken));
        Assert.False(await Scoop(list).VerifySmokeAsync("aria2", TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("error: No package.json was found for directory \"C:\\Example\"", true)]
    [InlineData("error: Lockfile not found", true)]
    [InlineData("error: The disk is full", false)]
    public void Bun_without_any_package_is_not_a_failure(string answer, bool isEmpty) => Assert.Equal(isEmpty, BunAdapter.HasNothingYet(answer));

    [Fact]
    public async Task What_went_wrong_is_told_in_plain_words()
    {
        var refused = await new NpmAdapter(NullLocalGuardLogger.Instance).UninstallAsync("bad name; x", null!, null, TestContext.Current.CancellationToken);

        Assert.False(refused.Succeeded);
        Assert.Contains("nothing was changed", refused.Summary, StringComparison.Ordinal);
    }
}
