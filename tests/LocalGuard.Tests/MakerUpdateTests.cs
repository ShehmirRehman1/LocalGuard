using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.FeedBuilder;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class MakerUpdateTests : IDisposable
{
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static readonly DateOnly Today = new(2026, 12, 23);
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-maker-").FullName;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    // ---- building the list ----

    private static ScoopRecipe? Recipe(string json, string name = "acme-paint")
    {
        using var document = JsonDocument.Parse(json);
        return ScoopReader.Read(name, document.RootElement);
    }

    [Fact]
    public void Recipes_AreRead()
    {
        var recipe = Recipe($$"""{"version":"4.2","homepage":"https://acme.com","architecture":{"64bit":{"url":["https://dl.acme.com/acme-4.2.exe#/dl.7z","x"],"hash":["{{Hash.ToUpperInvariant()}}","y"]},"32bit":{"url":"z","hash":"z"} },"checkver":{"url":"https://acme.com/news"} }""")!;
        Assert.Equal(("acme-paint", "4.2", "https://dl.acme.com/acme-4.2.exe", Hash, true), (recipe.Name, recipe.Version, recipe.Address, recipe.Sha256, recipe.IsInstaller));
        Assert.Equal(["https://acme.com", "https://acme.com/news"], recipe.WatchedPages);
    }

    [Theory]
    [InlineData("acme.exe", "", false)] // the program itself
    [InlineData("acme.zip", "", false)]
    [InlineData("acme-Setup.exe", "", true)]
    [InlineData("acme.msi", "", true)]
    [InlineData("acme.exe", ",\"innosetup\":true", true)]
    public void OnlyInstallers_Count(string file, string more, bool expected) =>
        Assert.Equal(expected, Recipe($$"""{"version":"1","url":"https://acme.com/{{file}}","hash":"{{Hash}}"{{more}} }""")!.IsInstaller);

    [Theory]
    [InlineData("md5:0123")]
    [InlineData("0123")]
    public void WithoutSha256_ThereIsNoRecipe(string hash) => Assert.Null(Recipe($$"""{"version":"1","url":"https://acme.com/a.msi","hash":"{{hash}}"}"""));

    private static ScoopRecipe From(string address, string version = "4.2", string homepage = "https://acme.com", string name = "acme-paint") => new(name, version, address, Hash, homepage, true, [homepage]);

    [Theory]
    [InlineData("https://dl.acme.com/a.msi", "https://acme.com", "acme")]
    [InlineData("https://dl.acme.co.uk/a.msi", "https://acme.co.uk", "acme")]
    [InlineData("https://github.com/acme/paint/releases/download/1/a.msi", "https://github.com/acme/paint", "acme")]
    [InlineData("https://github.com/copycat/paint/releases/download/1/a.msi", "https://github.com/acme/paint", null)]
    [InlineData("https://github.com/acme/paint/releases/download/1/a.msi", "https://acme.com", null)]
    [InlineData("https://acme.s3.amazonaws.com/a.msi", "https://acme.com", null)]
    [InlineData("https://downloads.sourceforge.net/acme/a.msi", "https://acme.com", null)]
    [InlineData("http://acme.com/a.msi", "https://acme.com", null)]
    [InlineData("https://acme.com:8443/a.msi", "https://acme.com", null)]
    [InlineData("https://acme.com@evil.com/a.msi", "https://acme.com", null)]
    public void OnlyTheMakersOwnServer_Counts(string address, string homepage, string? expected) => Assert.Equal(expected, MakerReleaseReader.MakerOf(From(address, homepage: homepage)));

    private static readonly CatalogApp Paint = WinGetIndexReader.Create("Acme.Paint", "Acme Paint", "4.1", "4.1.0", ["Acme Inc."]);

    [Theory]
    [InlineData("https://dl.acme.com/a.msi", "4.2", true)]
    [InlineData("https://dl.acme.com/a.msi", "4.1", true)] // same as the catalog: useful when WinGet does not recognise the copy
    [InlineData("https://dl.acme.com/a.msi", "4.0", false)] // behind
    [InlineData("https://dl.acme.com/a.msi", "2026.1", false)] // other numbering
    [InlineData("https://dl.other.com/a.msi", "4.2", false)] // other maker
    public void Releases_NeedTheRightMakerAndNumbering(string address, string version, bool expected) =>
        Assert.Equal(expected, MakerReleaseReader.Build([From(address, version)], [Paint], null, Today).Count == 1);

    [Fact]
    public void FirstSeen_StaysUntilTheVersionChanges()
    {
        var first = new HoleFeed { MakerReleases = MakerReleaseReader.Build([From("https://acme.com/a.msi")], [Paint], null, Today.AddDays(-5)) };
        Assert.Equal(Today.AddDays(-5), MakerReleaseReader.Build([From("https://acme.com/a.msi")], [Paint], first, Today)[0].FirstSeen);
        Assert.Equal(Today, MakerReleaseReader.Build([From("https://acme.com/a.msi", "4.3")], [Paint], first, Today)[0].FirstSeen);
    }

    // ---- finding updates on the PC ----

    private static HoleFeed Feed(string version = "4.2") => new() { MakerReleases = [new MakerRelease { Id = "acme-paint", Names = ["acmepaint"], Makers = ["acme"], Version = version, Url = "https://dl.acme.com/a.msi", Sha256 = Hash, Page = "https://acme.com", FirstSeen = Today }] };

    private static InstalledApplication Installed(string version, string maker = "Acme Inc.", string source = "WindowsRegistry") => new() { Name = "Acme Paint 4.1.0 (x64)", Version = version, Publisher = maker, Source = source };

    [Theory]
    [InlineData("4.1.0", "Acme Inc.", true)]
    [InlineData("4.2", "Acme Inc.", false)]
    [InlineData("4.3", "Acme Inc.", false)]
    [InlineData("4", "Acme Inc.", false)] // may be 4.2 written short
    [InlineData("4.1.0", "Somebody Else", false)]
    [InlineData("4.1.0", "", false)]
    [InlineData("strange", "Acme Inc.", false)]
    public void Updates_AreFoundOnlyWhenCertain(string version, string maker, bool expected)
    {
        var updates = new UpdateSummary();
        MakerUpdateFinder.Find([Installed(version, maker)], updates, Feed());
        Assert.Equal(expected, updates.FromMakers.Count == 1);
    }

    [Fact]
    public void WhatAPackageManagerOffers_IsNotListedTwice()
    {
        var updates = new UpdateSummary { PendingUpdates = [new PendingUpdateItem { Name = "Acme Paint", AvailableVersion = "4.1.5" }] };
        Assert.Equal((1, 1), MakerUpdateFinder.Find([Installed("4.1.0"), Installed("4.1.0", source: "Chocolatey")], updates, Feed()));
        Assert.Empty(updates.FromMakers);
    }

    [Fact]
    public void AHoleFinding_NamesTheMakersUpdate()
    {
        var feed = Feed();
        feed.Products = [new HoleProduct { Id = "paint", Name = "Acme Paint", Holes = [new HoleRange { Before = "4.2" }] }];
        var updates = new UpdateSummary { OnlineChecksPerformed = true, FromMakers = [new MakerUpdate { Name = "Acme Paint", NewVersion = "4.2" }] };
        var match = new VulnerabilityAdvisoryMatch { ListProductId = "paint", ProductName = "Acme Paint" };
        HoleFixAnnotator.Annotate([match], updates, feed);
        Assert.Equal(HoleFixState.UpdateClosesIt, match.FixState);
        Assert.Contains($"{Core.Guide.ScreenNames.Updates}, {Core.Guide.TabNames.NeedYou}", match.Remediation, StringComparison.Ordinal);
    }

    // ---- getting one ----

    private sealed class Server(byte[] content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content), RequestMessage = request });
    }

    private sealed class Installer(Action onStart) : IProgramRun
    {
        public ProgramCommand? Started { get; private set; }

        public StartResult Start(ProgramCommand command)
        {
            Started = command;
            Assert.True(File.Exists(command.Arguments.Length > 0 ? command.Arguments[4..^1] : command.Program));
            onStart();
            return StartResult.Started;
        }

        public bool IsRunning() => false;
    }

    private static FakeRegistry Registry(string version) => new FakeRegistry()
        .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\P", "DisplayName", "Acme Paint")
        .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\P", "DisplayVersion", version)
        .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\P", "Publisher", "Acme Inc.")
        .Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\P", "DisplayIcon", @"C:\Acme\paint.exe,0");

    private async Task<(bool Succeeded, string Message, ProgramCommand? Started)> InstallAsync(string installedSigner, string downloadSigner, bool isRightContent = true, bool installerWorks = true)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Windows only", null);
        var content = "installer"u8.ToArray();
        var registry = Registry("4.1");
        var db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        db.Initialize();
        var installer = new Installer(() => { if (installerWorks) registry.Set(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\P", "DisplayVersion", "4.2.0"); });
        using var server = new Server(content);
        using var service = new MakerUpdateService(db, NullLocalGuardLogger.Instance, registry, p => (true, p.StartsWith(@"C:\Acme", StringComparison.Ordinal) ? installedSigner : downloadSigner), () => installer, Path.Combine(_dir, "dl"), server);
        var update = new MakerUpdate { Name = "Acme Paint", Publisher = "Acme Inc.", InstalledVersion = "4.1", NewVersion = "4.2", Url = "https://dl.acme.com/a.msi", Sha256 = isRightContent ? Convert.ToHexStringLower(SHA256.HashData(content)) : Hash };

        var check = await service.CheckAsync(update);
        if (check.Signer is null) return (false, check.Problem, null);
        var (succeeded, message) = await service.InstallAsync(update, check.Signer);
        Assert.Empty(Directory.EnumerateFileSystemEntries(Path.Combine(_dir, "dl"))); // nothing is left behind
        Assert.Equal("UpdateFromMaker", db.GetRecentAuditEvents(1)[0].Action);
        return (succeeded, message, installer.Started);
    }

    [Fact]
    public async Task GenuineInstaller_IsOpenedAndTheVersionChecked()
    {
        if (!OperatingSystem.IsWindows()) return;
        var result = await InstallAsync("Acme Inc.", "Acme Inc.");
        Assert.True(result.Succeeded, result.Message);
        Assert.EndsWith("msiexec.exe", result.Started!.Program, StringComparison.OrdinalIgnoreCase);

        Assert.False((await InstallAsync("Acme Inc.", "Acme Inc.", installerWorks: false)).Succeeded);
    }

    [Theory]
    [InlineData("Acme Inc.", "Evil Corp", true)]
    [InlineData("Acme Inc.", "Signed (Unknown Publisher)", true)]
    [InlineData("Acme Inc.", "Acme Inc.", false)]
    [InlineData("Signed", "Signed", true)] // a name that says nothing must not match itself
    public async Task AnythingElse_IsNeverOpened(string installedSigner, string downloadSigner, bool isRightContent)
    {
        var result = await InstallAsync(installedSigner, downloadSigner, isRightContent);
        Assert.False(result.Succeeded);
        Assert.Null(result.Started);
    }
}
