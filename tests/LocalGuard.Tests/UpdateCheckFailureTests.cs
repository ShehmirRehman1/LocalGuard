using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>A package manager that could not answer must never be presented as "up to date".</summary>
public sealed class UpdateCheckFailureTests
{
    [Fact]
    public async Task FailedCheck_IsListedInSummaryAndDiagnostics()
    {
        var registry = new PackageAdapterRegistry([new ScriptedAdapter(failed: true)], NullLocalGuardLogger.Instance);
        var provider = new RegistryUpdateProvider(registry);

        var summary = await provider.CheckUpdatesAsync(true, [], CancellationToken.None);

        Assert.Equal(["Scripted"], summary.FailedChecks);
        Assert.False(Assert.Single(provider.LastAdapterDiagnostics).Succeeded);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UpdatesViewModel_ShowsUpToDateOnlyWhenEveryCheckAnswered(bool failed)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lg-check-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var db = new LocalGuardDb(Path.Combine(dir, "t.db"));
            db.Initialize();
            var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
            using var vm = new UpdatesViewModel(
                new MaintenanceExecutionService(new NoBroker(), registry, db), db,
                (_, _, _) => Task.FromResult(true), (_, _, _, _) => Task.FromResult(true),
                () => [], _ => { }, () => true, () => { }, () => Task.CompletedTask, _ => { }, _ => { });

            vm.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                Updates = new UpdateSummary { OnlineChecksPerformed = true, FailedChecks = failed ? ["WinGet"] : [] }
            });

            Assert.Equal(!failed, vm.ShowUpToDateBanner);
            Assert.Equal(failed, vm.ShowCheckFailedBanner);
            Assert.Equal(failed, vm.CheckFailedText.Contains("WinGet", StringComparison.Ordinal));
            Assert.Equal(!failed, vm.PlanSummaryText.Contains("up to date", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { Directory.Delete(dir, recursive: true); } catch { /* Cleanup */ }
        }
    }

    [Theory]
    [InlineData(false, 0, false, true)]
    [InlineData(true, 0, true, true)]
    [InlineData(true, 1, false, true)]
    [InlineData(true, 0, false, false)]
    [InlineData(true, 2, false, false)]
    public void DescribeCheckFailure_CoversMissingTimeoutAndErrorExits(bool started, int exit, bool timedOut, bool expectFailure)
    {
        var reason = BasePackageAdapter.DescribeCheckFailure("tool", new ProcessRunResult(started, exit, "", "", timedOut), 0, 2);
        Assert.Equal(expectFailure, reason is not null);
    }

    [Fact]
    public async Task RegistryCheck_NoLookupAnswered_IsAFailedCheck()
    {
        var res = await new ScriptedAdapter(failed: false).CheckRegistryAsync(["a", "b"], _ => null);
        Assert.True(res.CheckFailed);
    }

    [Fact]
    public async Task RegistryCheck_SomeLookupsUnanswered_KeepsResultsAndExplains()
    {
        var res = await new ScriptedAdapter(failed: false).CheckRegistryAsync(["a", "b"], id => id == "a" ? "2.0.0" : null);
        Assert.False(res.CheckFailed);
        Assert.Equal("a", Assert.Single(res.PendingUpdates).Id);
        Assert.Contains("1 of 2", res.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RegistryCheck_InstalledListUnreadable_IsAFailedCheck()
    {
        var res = await new ScriptedAdapter(failed: false).CheckRegistryAsync([], _ => "1.0.0", discoveryFailed: true);
        Assert.True(res.CheckFailed);
    }

    private const string EnglishTable =
        "Name       Id            Version Available Source\n" +
        "--------------------------------------------------\n" +
        "Git        Git.Git       2.48.0  2.49.0    winget\n" +
        "1 upgrades available.\n";

    [Theory]
    [InlineData(EnglishTable)]
    [InlineData("\r   - \r                    \rName       ID            Version Verfügbar Quelle\n--------------------------------------------------\nGit        Git.Git       2.48.0  2.49.0    winget\n1 Aktualisierungen verfügbar.\n")]
    [InlineData("名称       ID            版本    可用      源\n--------------------------------------------------\nGit        Git.Git       2.48.0  2.49.0    winget\n1 升级可用。\n")]
    public void WinGetTable_IsReadInAnyDisplayLanguage(string output)
    {
        var item = Assert.Single(WinGetAdapter.ParseUpgradeTable(output));
        Assert.Equal(("Git.Git", "2.48.0", "2.49.0"), (item.Id, item.CurrentVersion, item.AvailableVersion));
    }

    [Fact]
    public void WinGetTable_WideCharactersInAppName_DoNotShiftColumns()
    {
        const string output =
            "Name       Id            Version Available Source\n" +
            "--------------------------------------------------\n" +
            "微信输入   Tencent.WX    1.0.0   1.2.0     winget\n";
        var item = Assert.Single(WinGetAdapter.ParseUpgradeTable(output));
        Assert.Equal(("微信输入", "Tencent.WX", "1.0.0", "1.2.0"), (item.Name, item.Id, item.CurrentVersion, item.AvailableVersion));
    }

    [Theory]
    [InlineData(0, "No installed package found matching input criteria.", false)]
    [InlineData(unchecked((int)0x8A15002B), "No applicable upgrade found.", false)]
    [InlineData(unchecked((int)0x8A150014), "No installed package found matching input criteria.", false)]
    [InlineData(unchecked((int)0x8A15000F), "Failed when opening source(s)", true)]
    [InlineData(0, "??\n--------------------\n??", true)]
    public void WinGetOutput_UnreadableOrErrored_IsAFailedCheck(int exit, string output, bool expectFailure)
    {
        var reason = WinGetAdapter.DescribeUpgradeListFailure(new ProcessRunResult(true, exit, output, "", false));
        Assert.Equal(expectFailure, reason is not null);
    }

    [Fact]
    public void VsCodeMarketplace_PicksNewestStableVersion_NotThePreReleaseListedFirst()
    {
        const string json = """
            {"results":[{"extensions":[{"publisher":{"publisherName":"sample"},"extensionName":"tool","versions":[
              {"version":"2026.15.1","properties":[{"key":"Microsoft.VisualStudio.Code.PreRelease","value":"true"}]},
              {"version":"2024.8.1","properties":[]},
              {"version":"2026.14.0"}]},
              {"publisher":{"publisherName":"sample"},"extensionName":"preview-only","versions":[
              {"version":"0.2.0","properties":[{"key":"Microsoft.VisualStudio.Code.PreRelease","value":"true"}]}]}]}]}
            """;

        var versions = PackageRegistryHttpClient.ParseVsCodeExtensionVersions(json);

        Assert.Equal("2026.14.0", versions["sample.tool"]);
        Assert.Equal("0.2.0", versions["sample.preview-only"]); // nothing stable exists, so the installed copy is a pre-release too
    }

    private sealed class NoBroker : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => Task.FromResult(new BrokerResult());
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerBatchResult());
    }

    private sealed class ScriptedAdapter(bool failed) : BasePackageAdapter(NullLocalGuardLogger.Instance)
    {
        public override string Id => "scripted";
        public override string DisplayName => "Scripted";
        public override AdapterCapabilities Capabilities => AdapterCapabilities.CheckOutdated;
        public override Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult());
        public override Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) =>
            Task.FromResult(failed ? FailedCheck("offline") : new AdapterUpdateCheckResult { AdapterId = Id });

        public Task<AdapterUpdateCheckResult> CheckRegistryAsync(string[] ids, Func<string, string?> latest, bool discoveryFailed = false) =>
            CheckAgainstRegistryAsync(
                new AdapterDiscoveryResult
                {
                    DiscoveryFailed = discoveryFailed,
                    Applications = ids.Select(i => new InstalledApplication { Name = i, PackageId = i, Version = "1.0.0" }).ToList()
                },
                25, "items", "the registry", id => Task.FromResult(latest(id)), null, CancellationToken.None);
    }
}
