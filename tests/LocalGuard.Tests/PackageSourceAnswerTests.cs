using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Real answers of package managers that were once read wrongly.</summary>
public sealed class PackageSourceAnswerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-source-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Scoop_OffersOnlyRowsWithANewerVersion()
    {
        const string output = """
            WARN  Scoop bucket(s) out of date. Run 'scoop update' to get the latest changes.

            Name      Installed Version Latest Version Missing Dependencies Info
            ----      ----------------- -------------- -------------------- ----
            7zip      24.08             24.09
            broken    1.0                                                   Install failed
            held      1.0               2.0                                 Held package
            needs     3.1                              vcredist             Manifest removed

            """;

        var updates = ScoopAdapter.ParseStatus(output);

        var only = Assert.Single(updates);
        Assert.Equal(("7zip", "24.08", "24.09"), (only.Id, only.CurrentVersion, only.AvailableVersion));
        Assert.NotNull(ScoopAdapter.DescribeOldList(output));
        Assert.Null(ScoopAdapter.DescribeOldList("Everything is ok!"));
    }

    [Fact]
    public void Node_NeverOffersAnOlderVersion()
    {
        const string json = """{"typescript":{"current":"6.0.0-beta.2","latest":"5.9.3"},"eslint":{"current":"9.1.0","latest":"9.2.0"},"gone":{"latest":"1.0.0"}}""";
        Assert.Equal("eslint", Assert.Single(BasePackageAdapter.ParseNodeOutdated(json, "npm", [])).Id);
    }

    [Theory]
    [InlineData("stable-x86_64-pc-windows-msvc - Update available : 1.70.0 (90c541806 2023-05-31) -> 1.71.0 (8ede3aae2 2023-07-12)", "stable-x86_64-pc-windows-msvc", "1.70.0", "1.71.0")]
    [InlineData("nightly-x86_64-pc-windows-msvc - update available: 1.90.0-nightly (29483883e 2025-08-04) -> 1.91.0-nightly (abc 2025-08-20)", "nightly-x86_64-pc-windows-msvc", "1.90.0-nightly", "1.91.0-nightly")]
    [InlineData("rustup - Update available : 1.27.1 -> 1.28.2", "rustup", "1.27.1", "1.28.2")]
    public void Rustup_ReadsTheToolchainAndBothVersions(string line, string id, string current, string available)
    {
        var update = Assert.Single(RustupAdapter.ParseCheck($"other - Up to date : 1.0.0\n{line}\n"));
        Assert.Equal((id, current, available), (update.Id, update.CurrentVersion, update.AvailableVersion));
        Assert.True(BasePackageAdapter.IsSafePackageId(update.Id));
    }

    [Fact]
    public void GitHubExtensions_AreFoundInTheRealAnswer()
    {
        var update = Assert.Single(GhExtensionAdapter.ParseDryRunOutput("[  dash]: would have upgraded from v4.5.0 to v4.6.1\n[models]: already up to date\n"));
        Assert.Equal("dash", update.Id);
        Assert.Equal("4.6.1", update.AvailableVersion.TrimStart('v'));

        GhExtensionAdapter.UseRepositoryNames([update], [new InstalledApplication { Name = "gh dash", PackageId = "dlvhdr/gh-dash", Version = "v4.5.0" }]);
        Assert.Equal("dlvhdr/gh-dash", update.Id);
    }

    [Fact]
    public void Cargo_KnowsWhichToolsDoNotComeFromTheRegistry()
    {
        var apps = CargoAdapter.ParseCargoInstallList("ripgrep v14.1.0:\n    rg.exe\nmy-local v0.3.0 (C:\\src\\my-local):\n    my-local.exe\n");
        Assert.Equal("ripgrep", Assert.Single(apps, a => a.InstallLocation is null).Name);
    }

    [Fact]
    public void Go_AToolBuiltFromLocalFilesHasNoKnownVersion()
    {
        var app = GoToolAdapter.ParseGoVersionModuleOutput("x.exe: go1.24\n\tpath\texample.com/x\n\tmod\texample.com/x\t(devel)\t\n", "x", "x.exe");
        Assert.Equal(string.Empty, app!.Version);
    }

    [Fact]
    public void Go_TheModuleIsLookedForUpwardsFromThePackage() =>
        Assert.Equal(["golang.org/x/tools/cmd/goimports", "golang.org/x/tools/cmd", "golang.org/x/tools", "golang.org/x"], GoToolAdapter.PossibleModules("golang.org/x/tools/cmd/goimports"));

    [Theory]
    [InlineData("Found Google Chrome [Google.Chrome]\nVersion: 136.0.1\nPublisher: Google")]
    [InlineData("Gefunden Google Chrome [Google.Chrome]\r\nVersion: 136.0.1\r\nHerausgeber: Google")]
    [InlineData("  \rGoogle Chrome [Google.Chrome] が見つかりました\nバージョン: 136.0.1\n発行者: Google")]
    public void WinGet_ReadsTheVersionInEveryLanguage(string output) => Assert.Equal("136.0.1", WinGetAdapter.ParseWinGetShowVersion(output));

    [Fact]
    public void WinGet_AnUnreadableAnswerIsNotAnEmptyList()
    {
        Assert.Null(WinGetAdapter.ParseWinGetClientJson("WARNING: something else"));
        Assert.Empty(WinGetAdapter.ParseWinGetClientJson("[]")!);
    }

    [Fact]
    public async Task AnUnknownInstalledVersion_IsNotCalledOld()
    {
        var result = await new Tool().Check(new InstalledApplication { Name = "a", PackageId = "a", Version = "" }, new InstalledApplication { Name = "b", PackageId = "b", Version = "1.0" });
        Assert.Equal("b", Assert.Single(result.PendingUpdates).Id);
        Assert.StartsWith("1 of 2", result.Note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("2.0.0-rc.9", "2.0.0-rc.10", true)]
    [InlineData("2.0.0-rc.10", "2.0.0-rc.9", false)]
    public void PreReleases_AreComparedByNumber(string current, string candidate, bool newer) => Assert.Equal(newer, PackageRegistryHttpClient.IsNewerVersion(current, candidate));

    [Fact]
    public async Task PowerShellModules_AreReadWithTheirRealVersion()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "Versioned", "1.9.0"));
        Directory.CreateDirectory(Path.Combine(_dir, "Versioned", "1.10.0"));
        Directory.CreateDirectory(Path.Combine(_dir, "Plain", "en-US"));

        var apps = (await new PowerShellModuleAdapter(NullLocalGuardLogger.Instance, [_dir]).DiscoverInstalledAsync(CancellationToken.None)).Applications;

        Assert.Equal("1.10.0", apps.Single(a => a.Name == "Versioned").Version);
        Assert.Equal(string.Empty, apps.Single(a => a.Name == "Plain").Version);
    }

    [Fact]
    public void GoingBackToAnOldModule_RemovesTheNewerOne()
    {
        var script = PowerShellModuleScripts.GoBack("PSReadLine", "2.3.5", forEveryone: true);
        Assert.Contains("Uninstall-Module", script, StringComparison.Ordinal);
        Assert.Contains("-gt [version]'2.3.5'", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Gem_NewerVersionsAreFoundForGoingBack() =>
        Assert.Equal(["2.6.2", "2.5.0"], GemAdapter.NewerThan("bundler (2.6.2, 2.5.0, 2.4.22, default: 2.3.7)\n", "bundler", "2.4.22"));

    private sealed class Tool() : BasePackageAdapter(NullLocalGuardLogger.Instance)
    {
        public override string Id => "tool";
        public override string DisplayName => Id;
        public override AdapterCapabilities Capabilities => AdapterCapabilities.Discover;
        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterUpdateCheckResult> Check(params InstalledApplication[] apps) =>
            CheckAgainstRegistryAsync(new AdapterDiscoveryResult { Applications = [.. apps] }, "tools", "a registry", _ => Task.FromResult<string?>("2.0"), null, CancellationToken.None);
    }
}
