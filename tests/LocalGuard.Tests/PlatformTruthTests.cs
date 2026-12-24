using System.Net;
using System.Runtime.InteropServices;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Found while every line of the Platform project was read: cases that nobody had thought of, and words that nobody understands.</summary>
public sealed class PlatformTruthTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-platform-").FullName;
    private readonly LocalGuardDb _db;

    public PlatformTruthTests() => _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private sealed class NoOpenApps : IOpenApps
    {
        public IReadOnlyList<OpenApp> Find(string folder) => [];
        public Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct) => Task.FromResult(true);
        public OpenOutcome Reopen(OpenApp app) => OpenOutcome.Opened;
    }

    private sealed class SlowManager : BasePackageAdapter
    {
        public SlowManager() : base(NullLocalGuardLogger.Instance) { }
        public override string Id => "npm";
        public override string DisplayName => "npm";
        public override AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade;
        public override bool IsSupportedOnCurrentOs() => true;
        public override Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id });
        public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
        {
            await Task.Delay(400, ct);
            return true;
        }
    }

    [Fact]
    public async Task Every_update_of_a_long_list_gets_the_same_time_for_its_check()
    {
        var results = Enumerable.Range(1, 5).Select(i => new UpdateItemResult(
            new MaintenancePlanItem { Order = i, Update = new PendingUpdateItem { Id = $"app{i}", Name = $"app{i}", Source = "npm", CurrentVersion = "1.0", AvailableVersion = "2.0" } }, new SlowManager(), i) { Started = true, Outcome = UpdateOutcome.Succeeded }).ToList();

        await new UpdateVerifier(_db, NullLocalGuardLogger.Instance, new NoOpenApps(), TimeSpan.FromSeconds(1.5)).VerifyAsync(results, []);

        Assert.All(results, r => Assert.True(r.SmokePassed));
    }

    [Fact]
    public async Task A_source_without_updates_is_explained_in_plain_words()
    {
        var service = new MaintenanceExecutionService(new AppTestEnv.StubBrokerClient(), new PackageAdapterRegistry([], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => 100);

        var update = await service.UpgradeSingleItemAsync(new PendingUpdateItem { Id = "a", Name = "A", Source = "WindowsRegistry" }, ct: TestContext.Current.CancellationToken);
        var uninstall = await service.UninstallPackageAsync("WindowsRegistry", "a", ct: TestContext.Current.CancellationToken);

        Assert.Equal("LocalGuard cannot update this one itself. Look for the update in the app.", update.Details);
        Assert.Equal("LocalGuard cannot uninstall this one itself.", uninstall.Summary);
    }

    // ---- search path ----

    [Fact]
    public void The_same_folder_with_another_ending_counts_as_double()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (cleaned, doubles, missing, _) = PathRepairService.BuildCleanedPath(@"C:\Tools;C:\Tools\;%SystemRoot%\x;" + Environment.GetEnvironmentVariable("SystemRoot") + @"\X", _ => true, ignoreCase: true);
        Assert.Equal((@"C:\Tools;%SystemRoot%\x", 2, 0), (cleaned, doubles, missing));
    }

    [Fact]
    public void A_folder_behind_a_name_that_is_not_known_yet_stays()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string path = @"%LG_SET_AFTER_THE_START%\bin;C:\Gone";
        Assert.Equal((@"%LG_SET_AFTER_THE_START%\bin", 1), (PathRepairService.BuildCleanedPath(path, _ => false, ignoreCase: true).CleanedPath, PathRepairService.BuildCleanedPath(path, _ => false, ignoreCase: true).MissingRemoved));
    }

    // ---- AI settings ----

    /// <summary>These files hold passwords of services. A new copy for every click would spread them.</summary>
    [Fact]
    public void Switching_a_server_often_keeps_one_copy_of_the_settings()
    {
        var file = Path.Combine(_dir, "mcp.json");
        File.WriteAllText(file, """{"mcpServers":{"a":{"command":"npx"}}}""");
        for (var i = 0; i < 3; i++)
        {
            Assert.True(AiWorkspaceAdapter.ToggleMcpServer(Assert.Single(AiWorkspaceAdapter.ParseMcpJsonConfig(File.ReadAllText(file), "test", file))).Succeeded);
        }

        Assert.Equal("mcp.json.before-localguard.bak", Path.GetFileName(Assert.Single(Directory.GetFiles(_dir, "*.bak"))));
    }

    // ---- updates from makers ----

    private sealed class Server(Stream content) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(content), RequestMessage = request });
    }

    /// <summary>A server that takes the request and then sends nothing more.</summary>
    private sealed class SilentStream : MemoryStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromSeconds(20), cancellationToken);
            return 0;
        }
    }

    private MakerUpdateService Makers(HttpMessageHandler server, Func<IProgramRun> run) => new(_db, NullLocalGuardLogger.Instance, new FakeRegistry(), _ => (true, "Acme Inc."), run, Path.Combine(_dir, "dl"), server);

    private static MakerUpdate Update(byte[] content) => new() { Name = "Acme Paint", Publisher = "Acme Inc.", InstalledVersion = "4.1", NewVersion = "4.2", Url = "https://dl.acme.com/a.msi", Sha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(content)) };

    [Fact]
    public async Task A_server_that_goes_silent_does_not_hold_the_update_forever()
    {
        using var server = new Server(new SilentStream());
        using var service = Makers(server, () => throw new InvalidOperationException());
        service.LongestSilence = TimeSpan.FromSeconds(0.5);

        var (succeeded, message) = await service.InstallAsync(Update([]), "Acme Inc.", ct: TestContext.Current.CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.False(succeeded);
        Assert.Equal("The download of Acme Paint was stopped or took too long.", message);
    }

    private sealed class UnknownRun : IProgramRun
    {
        public StartResult Start(ProgramCommand command) => StartResult.Started;
        public bool IsRunning()
        {
            Marshal.ThrowExceptionForHR(unchecked((int)0x800706BA)); // the service is not available
            return true;
        }
    }

    [Fact]
    public async Task When_Windows_does_not_say_what_is_running_the_update_still_ends_with_an_answer()
    {
        var content = "installer"u8.ToArray();
        using var server = new Server(new MemoryStream(content));
        using var service = Makers(server, () => new UnknownRun());

        var (succeeded, message) = await service.InstallAsync(Update(content), "Acme Inc.", ct: TestContext.Current.CancellationToken);

        Assert.False(succeeded);
        Assert.Contains("still shows the old version", message, StringComparison.Ordinal);
    }
}
