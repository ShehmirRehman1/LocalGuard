using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class AccountAppsTests
{
    private const int NotInstalled = unchecked((int)0x8A150014);

    [Fact]
    public void Only_apps_that_are_surely_for_this_account_skip_the_admin_prompt()
    {
        var items = new[] { "Mine.App", "Everyone.App", "Both.App", "Nowhere.App", "Vendor.LongNamedApp" }.Select(Admin).ToList();

        WinGetAdapter.MarkAccountApps(items, [Admin("mine.app"), Admin("Both.App"), Admin("Vendor.LongNamedApp")], [Admin("Everyone.App"), Admin("Both.App"), Admin("Vendor.LongNa…")]);

        var free = Assert.Single(items, i => i.SuggestedBrokerAction is null);
        Assert.Equal("Mine.App", free.Id);
        Assert.False(free.RequiresElevation);
        Assert.All(items.Where(i => i != free), i => Assert.True(i.RequiresElevation));
    }

    [Fact]
    public async Task Update_for_this_account_runs_without_the_helper()
    {
        var winget = new FakeWinget(_ => Done(0));
        var broker = new CountingBroker();

        var res = await winget.Adapter.UpgradeAsync(new PendingUpdateItem { Id = "Mine.App", Name = "Mine", Source = "WinGet" }, broker, null, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.False(res.UsedAdmin);
        Assert.Equal(0, broker.Calls);
        Assert.StartsWith("upgrade --id Mine.App --exact --source winget", Assert.Single(winget.Commands), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Failed_update_for_this_account_is_reported_and_never_retried_as_admin()
    {
        var winget = new FakeWinget(_ => Done(5));
        var broker = new CountingBroker();

        var res = await winget.Adapter.UpgradeAsync(new PendingUpdateItem { Id = "Mine.App", Name = "Mine", Source = "WinGet" }, broker, null, CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Contains("5", res.Summary, StringComparison.Ordinal);
        Assert.Equal(0, broker.Calls);
    }

    [Fact]
    public async Task Update_for_everyone_still_uses_the_helper()
    {
        var winget = new FakeWinget(_ => Done(0));
        var broker = new CountingBroker();

        var res = await winget.Adapter.UpgradeAsync(Admin("Everyone.App"), broker, null, CancellationToken.None);

        Assert.True(res.UsedAdmin);
        Assert.Equal(1, broker.Calls);
        Assert.Empty(winget.Commands);
    }

    [Theory]
    [InlineData(0, NotInstalled, false)] // only for this account
    [InlineData(0, 0, true)]             // for both
    [InlineData(NotInstalled, 0, true)]  // for everyone
    [InlineData(0, 1, true)]             // WinGet could not answer
    public async Task Rollback_asks_for_admin_unless_the_app_is_only_for_this_account(int accountExit, int everyoneExit, bool usesAdmin)
    {
        var winget = new FakeWinget(args => args.Contains("user") ? Done(accountExit) : args.Contains("machine") ? Done(everyoneExit) : new ProcessRunResult(true, 0, args[0] switch
        {
            "list" => "Name       Id        Version\r\n---------------------------\r\nSome App   Some.App  2.0.0\r\n",
            "show" => new string('a', 64),
            _ => string.Empty
        }, string.Empty, false));
        var broker = new CountingBroker();

        var res = await winget.Adapter.RollbackAsync("Some.App", "1.0.0", broker, null, CancellationToken.None);

        Assert.Equal(usesAdmin, res.UsedAdmin);
        Assert.Equal(usesAdmin ? 1 : 0, broker.Calls);
        Assert.Equal(!usesAdmin, winget.Commands.Exists(c => c.StartsWith("install --id Some.App --version 1.0.0", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(0, NotInstalled, false)]
    [InlineData(NotInstalled, 0, true)]
    public async Task Uninstall_asks_for_admin_unless_the_app_is_only_for_this_account(int accountExit, int everyoneExit, bool usesAdmin)
    {
        var winget = new FakeWinget(args => Done(args.Contains("user") ? accountExit : args.Contains("machine") ? everyoneExit : args[0] == "list" ? NotInstalled : 0)); // the last question comes after the uninstall
        var broker = new CountingBroker();

        var res = await winget.Adapter.UninstallAsync("Some.App", broker, null, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.Equal(usesAdmin, res.UsedAdmin);
        Assert.Equal(!usesAdmin, winget.Commands.Exists(c => c.StartsWith("uninstall --id Some.App --exact --source winget", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task An_update_for_this_account_that_needs_a_restart_is_done()
    {
        var winget = new FakeWinget(_ => Done(unchecked((int)0x8A150109)));
        var res = await winget.Adapter.UpgradeAsync(new PendingUpdateItem { Id = "Mine.App", Name = "Mine", Source = "WinGet" }, new CountingBroker(), null, CancellationToken.None);
        Assert.True(res.Succeeded);
        Assert.Contains("Restart the PC", res.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void Permission_text_follows_the_signature()
    {
        var unsigned = AdminPrompt.Describe("LocalGuard.Broker", "the helper", isSigned: false, null, onlyIfNeeded: false);
        var signed = AdminPrompt.Describe("LocalGuard.Broker", "the helper", isSigned: true, "Example Publisher", onlyIfNeeded: false);

        Assert.Contains("yellow", unsigned, StringComparison.Ordinal);
        Assert.Contains("unknown publisher", unsigned, StringComparison.Ordinal);
        Assert.Contains("Example Publisher", signed, StringComparison.Ordinal);
        Assert.DoesNotContain("yellow", signed, StringComparison.Ordinal);
        Assert.DoesNotContain("yellow", AdminPrompt.Describe("LocalGuard.Broker", "the helper", isSigned: null, null, onlyIfNeeded: true), StringComparison.Ordinal);
    }

    [Fact]
    public void Confirm_window_explains_the_permission_window_only_when_one_can_come()
    {
        if (!OperatingSystem.IsWindows()) return;

        Assert.Contains("LocalGuard.Broker", ActionConfirmationSpec.FromBrokerAction(BrokerActionId.CreateRestorePoint, null, "x").AdminPromptNote, StringComparison.Ordinal);
        Assert.Contains("LocalGuard.Broker", ActionConfirmationSpec.FromBrokerAction(BrokerActionId.ProtectionTurnOn, "folder-protection", "x").AdminPromptNote, StringComparison.Ordinal);
        Assert.StartsWith("If this needs", ActionConfirmationSpec.FromBasic("Rollback Package Version", "x", SafetyClassification.PotentiallyDisruptive, "x").AdminPromptNote, StringComparison.Ordinal);
        Assert.Null(ActionConfirmationSpec.FromBasic("Clean Caches", "x", SafetyClassification.PotentiallyDisruptive, "x").AdminPromptNote);
    }

    [Fact]
    public void Confirm_window_counts_the_updates_that_need_permission()
    {
        Assert.Contains("no Windows Admin permission", UpdatesViewModel.DescribeAdminNeed(0, 3), StringComparison.Ordinal);
        Assert.StartsWith("2 of 5", UpdatesViewModel.DescribeAdminNeed(2, 5), StringComparison.Ordinal);
        Assert.StartsWith("Requires", UpdatesViewModel.DescribeAdminNeed(2, 2), StringComparison.Ordinal);
    }

    private static PendingUpdateItem Admin(string id) =>
        new() { Id = id, Name = id, Source = "WinGet", RequiresElevation = true, SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage };

    private static ProcessRunResult Done(int exitCode) => new(true, exitCode, string.Empty, string.Empty, false);

    private sealed class FakeWinget
    {
        public FakeWinget(Func<IReadOnlyList<string>, ProcessRunResult> answer) =>
            Adapter = new WinGetAdapter(NullLocalGuardLogger.Instance, (args, _, _) =>
            {
                lock (Commands) Commands.Add(string.Join(' ', args));
                return Task.FromResult(answer(args));
            }, () => [new RemovableApp("k", "Some App", "2.0.0", "Maker", null, "MsiExec.exe /X{1}", true)]);

        public WinGetAdapter Adapter { get; }
        public List<string> Commands { get; } = [];
    }

    private sealed class CountingBroker : IBrokerClient
    {
        public int Calls { get; private set; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new BrokerBatchResult { Succeeded = true });
        }
    }
}
