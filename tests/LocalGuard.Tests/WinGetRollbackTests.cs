using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Seen live: WinGet installed the old version next to the new one, and LocalGuard said that the old version was back.</summary>
public sealed class WinGetRollbackTests : IDisposable
{
    private const string Fingerprint = "Installer SHA256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string Row = "Some App 2.0   Some.App  2.0\r\n";
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-goback-").FullName;
    private readonly List<string> _commands = [];
    private readonly Helper _helper = new();
    private string _installedVersion = "2.0";

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    [Theory]
    [InlineData("\"C:\\Apps\\Some\\uninstall.exe\" /S", "nullsoft", "nullsoft")]
    [InlineData("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}", "wix", "wix")]
    [InlineData("winget uninstall --product-code Some.App", "portable", "portable")]
    public async Task The_old_version_comes_from_the_same_kind_of_installer(string uninstall, string offered, string expected)
    {
        var result = await Adapter(uninstall, offered).RollbackAsync("Some.App", "1.0", _helper, null, CancellationToken.None);

        Assert.True(result.Succeeded);
        var step = Assert.Single(_helper.Steps);
        Assert.Equal((expected, "1.0"), (step.InstallerType, step.TargetVersion));
        Assert.True(BrokerRequestRules.ValidateStep(step).IsValid);
    }

    [Theory]
    [InlineData("\"C:\\Apps\\Some\\uninstall.exe\"", "wix", Row, "would replace")] // only the other kind exists
    [InlineData(null, "exe", Row, "does not say clearly")]
    [InlineData("\"C:\\Apps\\Some\\uninstall.exe\"", "exe", Row + "Some App (MSI) Some.App  1.0\r\n", "more than once")]
    public async Task When_the_app_would_end_up_installed_twice_nothing_is_changed(string? uninstall, string offered, string rows, string reason)
    {
        var result = await Adapter(uninstall, offered, rows).RollbackAsync("Some.App", "1.0", _helper, null, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.StartsWith("Nothing was changed.", result.Summary, StringComparison.Ordinal);
        Assert.Contains(reason, result.Summary, StringComparison.Ordinal);
        Assert.Empty(_helper.Steps);
        Assert.DoesNotContain(_commands, c => c.StartsWith("install", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("2.0", false, "2.0 is still installed")]
    [InlineData("1.0", true, "")]
    [InlineData("1.0.0.0", true, "")]
    [InlineData("", true, "could not check")]
    public async Task Going_back_counts_only_when_the_old_version_is_there(string installedAfterwards, bool expected, string says)
    {
        var db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        db.AppendRollbackRecord(new PackageRollbackRecord { Source = "Fake", PackageId = "Some.App", PackageName = "Some App", PreviousVersion = "1.0", NewVersion = "2.0" });
        _installedVersion = installedAfterwards;
        var registry = new PackageAdapterRegistry([new FakeManager(() => _installedVersion)], NullLocalGuardLogger.Instance);

        var (succeeded, message) = await new PackageRollback(_helper, registry, db).RunAsync("Fake", "Some.App", "1.0", "Test", CancellationToken.None);

        Assert.Equal(expected, succeeded);
        Assert.Contains(says, message, StringComparison.Ordinal);
        Assert.Equal(expected, Assert.Single(db.GetRecentRollbackRecords(5)).RolledBack);
    }

    [Theory]
    [InlineData(BrokerActionId.WingetRollbackPackage, "exe", true)]
    [InlineData(BrokerActionId.WingetRollbackPackage, null, false)]
    [InlineData(BrokerActionId.WingetRollbackPackage, "exe --override x", false)]
    [InlineData(BrokerActionId.WingetUpgradePackage, "exe", false)]
    public void The_helper_takes_only_known_kinds_and_only_for_going_back(BrokerActionId action, string? type, bool valid) =>
        Assert.Equal(valid, BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = action, TargetId = "Some.App", TargetVersion = "1.0", InstallerType = type }).IsValid);

    private WinGetAdapter Adapter(string? uninstall, string offered, string rows = Row) => new(NullLocalGuardLogger.Instance, (args, _, _) =>
    {
        lock (_commands) _commands.Add(string.Join(' ', args));
        var type = args.Contains("--installer-type") ? args[args.ToList().IndexOf("--installer-type") + 1] : null;
        return Task.FromResult(args[0] switch
        {
            "show" => Answer(type == offered ? Fingerprint : "No applicable installer"), // WinGet ends with 0 in both cases
            "list" when args.Contains("--scope") => new ProcessRunResult(true, args.Contains("machine") ? 0 : unchecked((int)0x8A150014), string.Empty, string.Empty, false),
            "list" => Answer("Name           Id        Version\r\n-------------------------------\r\n" + rows),
            _ => Answer(string.Empty)
        });
    }, () => [new RemovableApp("k", "Some App 2.0", "2.0", "Maker", null, uninstall, true), new RemovableApp("o", "Other App", "2.0", "Maker", null, "MsiExec.exe /X{0}", true)]);

    private static ProcessRunResult Answer(string text) => new(true, 0, text, string.Empty, false);

    private sealed class Helper : IBrokerClient
    {
        public List<BrokerBatchStep> Steps { get; } = [];
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            Steps.AddRange(request.Steps);
            return Task.FromResult(new BrokerBatchResult { Succeeded = true });
        }
    }

    private sealed class FakeManager(Func<string> installed) : BasePackageAdapter(NullLocalGuardLogger.Instance)
    {
        public override string Id => "Fake";
        public override string DisplayName => "Fake";
        public override AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Rollback;
        protected override string CliCommandName => "none";
        public override bool IsSupportedOnCurrentOs() => true;

        public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult
        {
            AdapterId = Id,
            Applications = installed().Length == 0 ? [] : [new InstalledApplication { Name = "Some App", PackageId = "Some.App", Version = installed(), Source = Id }]
        });

        public override Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Done." });
    }
}
