using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Updating, going back and uninstalling, with the answers that the real tools gave on a test PC.</summary>
public sealed class SourceChangeTests
{
    private static readonly IBrokerClient NoAdministrator = null!; // these sources never ask for it

    private static string ScoopList(string? version) => $"Installed apps:\n\nName Version Source Updated Info\n---- ------- ------ ------- ----\n{(version is null ? string.Empty : $"jq   {version}  main   2026-12-23\n")}";

    /// <summary>Scoop ends with code 0 also when it did nothing.</summary>
    private static ScoopAdapter Scoop(string answer, string? versionAfter) => new(NullLocalGuardLogger.Instance, (arguments, _, _) =>
        Task.FromResult(new ProcessRunResult(true, 0, arguments[0] == "list" ? ScoopList(versionAfter) : answer, string.Empty, false)));

    private static readonly PendingUpdateItem Update = new() { Name = "jq", Id = "jq", CurrentVersion = "1.7", AvailableVersion = "1.8.2", Source = "Scoop" };

    [Fact]
    public async Task Scoop_SaysOnlyWhatReallyHappened()
    {
        const string noGit = "Scoop uses Git to update itself. Run 'scoop install git' and try again.";
        var update = await Scoop(noGit, "1.7").UpgradeAsync(Update, NoAdministrator, null, CancellationToken.None);
        Assert.False(update.Succeeded);
        Assert.Contains("scoop install git", update.Summary, StringComparison.Ordinal);
        Assert.False((await Scoop("ERROR 'jq' isn't installed", "1.8.2").RollbackAsync("jq", "1.7", NoAdministrator, null, CancellationToken.None)).Succeeded);
        Assert.False((await Scoop("ERROR in use", "1.8.2").UninstallAsync("jq", NoAdministrator, null, CancellationToken.None)).Succeeded);

        Assert.True((await Scoop("ok", "1.8.2").UpgradeAsync(Update, NoAdministrator, null, CancellationToken.None)).Succeeded);
        Assert.True((await Scoop("ok", "1.7").RollbackAsync("jq", "1.7", NoAdministrator, null, CancellationToken.None)).Succeeded);
        Assert.True((await Scoop("ok", null).UninstallAsync("jq", NoAdministrator, null, CancellationToken.None)).Succeeded);
    }

    /// <summary>On Windows Composer is a batch file, and "^" is refused there because cmd.exe reads it as a command sign.</summary>
    [Fact]
    public void Composer_CanUpdateOnWindows()
    {
        var item = new PendingUpdateItem { Name = "phpunit/php-timer", Id = "phpunit/php-timer", CurrentVersion = "6.0.0", AvailableVersion = "9.0.0", Source = "composer" };
        Assert.DoesNotContain(ComposerAdapter.UpdateArguments(item), ProcessRunner.ContainsCmdMetacharacters);
        Assert.Equal("phpunit/php-timer", ComposerAdapter.UpdateArguments(item)[^1]);
    }

    /// <summary>mise keeps a tool in its settings after "uninstall" and lists it as missing.</summary>
    [Fact]
    public void Mise_AToolThatIsOnlyInItsSettings_IsNotInstalled()
    {
        Assert.Empty(MiseAdapter.ParseMiseListJson("""{"jq":[{"version":"1.7","installed":false,"active":false}]}"""));
        Assert.Empty(MiseAdapter.ParseMiseOutdatedJson("""{"jq":{"name":"jq","requested":"1.7","current":null,"bump":null,"latest":"1.8.2"}}"""));
        Assert.Equal("1.7", Assert.Single(MiseAdapter.ParseMiseListJson("""{"jq":[{"version":"1.6","installed":false},{"version":"1.7","installed":true,"active":true}]}""")).Version);
    }

    /// <summary>After going back, mise holds the tool at that version and would never offer a newer one again.</summary>
    [Fact]
    public void Mise_NamesToolsThatItsSettingsHoldBack()
    {
        const string answer = """{"jq":{"requested":"1.7","current":"1.7","bump":"1.8","latest":"1.8.2"},"node":{"requested":"latest","current":"22.1.0","bump":null,"latest":"22.2.0"}}""";
        Assert.Equal("The settings of mise hold back: jq 1.7 (newest: 1.8.2). To change that, use 'mise use -g name@latest'.", MiseAdapter.DescribeHeldBack(answer));
        Assert.Null(MiseAdapter.DescribeHeldBack("{}"));
    }

    [Fact]
    public async Task Mise_UninstallAlsoForgetsTheTool()
    {
        List<string> asked = [];
        var listed = "{}";
        var mise = new MiseAdapter(NullLocalGuardLogger.Instance, (arguments, _, _) =>
        {
            asked.Add(string.Join(' ', arguments));
            return Task.FromResult(new ProcessRunResult(true, 0, arguments[0] == "ls" ? listed : string.Empty, string.Empty, false));
        });
        Assert.True((await mise.UninstallAsync("jq", NoAdministrator, null, CancellationToken.None)).Succeeded);
        Assert.Equal(["unuse -g jq", "uninstall --all jq", "ls --json"], asked);

        listed = """{"jq":[{"version":"1.7","installed":true,"active":true}]}""";
        var kept = await mise.UninstallAsync("jq", NoAdministrator, null, CancellationToken.None);
        Assert.False(kept.Succeeded);
        Assert.Contains("still there", kept.Summary, StringComparison.Ordinal);
    }

    /// <summary>After going back, uv holds the tool at that version. Its own "upgrade" then does nothing and still ends with code 0.</summary>
    [Theory]
    [InlineData("ruff v0.6.0 [required: ==0.6.0]\n- ruff\n", true, true)]
    [InlineData("ruff v0.6.0 [required: ==0.6.0] [with: extra]\n- ruff\n", false, false)]
    public async Task Uv_UpdatesAToolThatWasHeldBack(string list, bool isInstalledAgain, bool succeeded)
    {
        List<string> asked = [];
        var uv = new UvAdapter(NullLocalGuardLogger.Instance, (arguments, _, _) =>
        {
            asked.Add(string.Join(' ', arguments));
            return Task.FromResult(new ProcessRunResult(true, 0, arguments[1] == "list" ? list : string.Empty, string.Empty, false));
        });
        var result = await uv.UpgradeAsync(new() { Name = "ruff", Id = "ruff", CurrentVersion = "0.6.0", AvailableVersion = "0.17.8", Source = "uv" }, NoAdministrator, null, CancellationToken.None);
        Assert.Equal(isInstalledAgain, asked.Contains("tool install ruff@latest"));
        Assert.Equal(succeeded, result.Succeeded);
    }

    /// <summary>Right after a restart, 10 of 15 sources gave no answer within 8 to 20 seconds, so their updates were missing.</summary>
    [Fact]
    public void ASlowPc_HasTimeToAnswer()
    {
        var folder = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.Platform", "Adapters");
        var tooShort = Directory.GetFiles(folder, "*.cs")
            .SelectMany(file => File.ReadLines(file).Select((line, i) => (Place: $"{Path.GetFileName(file)}:{i + 1}", line)))
            .Where(l => System.Text.RegularExpressions.Regex.IsMatch(l.line, @", \d{4,5}, (ct|cancellationToken)\)", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(1)))
            .Select(l => l.Place);
        Assert.Empty(tooShort);
    }

    [Fact]
    public void ColourCodes_AreNotPartOfAnAnswer() =>
        Assert.Equal("Found latest stable version v2.9.10 [y]", ProcessRunner.WithoutColours("\u001b[0m\u001b[38;5;245mFound latest stable version \u001b[32mv2.9.10\u001b[39m [y]"));

    [Theory]
    [InlineData("Current Deno version: v2.1.0\nFound latest stable version v2.9.10\nUpgraded successfully (dry run)", 1, false)]
    [InlineData("Current Deno version: v2.1.0\nLocal deno version 2.1.0 is the most recent release", 0, false)]
    [InlineData("Something new that nobody has read yet", 0, true)]
    public async Task Deno_AnAnswerThatCannotBeRead_IsNotCalledUpToDate(string answer, int updates, bool failed)
    {
        var deno = new DenoAdapter(NullLocalGuardLogger.Instance, (arguments, _, _) =>
            Task.FromResult(new ProcessRunResult(true, 0, arguments[0] == "--version" ? "deno 2.1.0 (stable, release)" : answer, string.Empty, false)));
        var result = await deno.CheckOutdatedAsync([], CancellationToken.None);
        Assert.Equal(updates, result.PendingUpdates.Count);
        Assert.Equal(failed, result.CheckFailed);
    }

    [Fact]
    public void GoingBack_IsAllowedExplicitly()
    {
        Assert.Equal(["tool", "update", "-g", "dotnetsay", "--version", "2.1.4", "--allow-downgrade"], DotnetToolAdapter.GoBackArguments("dotnetsay", "2.1.4"));
        Assert.Contains("-Scope CurrentUser", PowerShellModuleScripts.GoBack("powershell-yaml", "0.4.2", forEveryone: false), StringComparison.Ordinal);
        Assert.Contains("-Scope AllUsers", PowerShellModuleScripts.GoBack("powershell-yaml", "0.4.2", forEveryone: true), StringComparison.Ordinal);
    }
}
