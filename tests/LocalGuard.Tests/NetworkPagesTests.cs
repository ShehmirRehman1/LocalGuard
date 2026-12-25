using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Platform.Windows.Network;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Network. Nothing real is blocked, asked or forgotten.</summary>
public sealed class NetworkPagesTests : IDisposable
{
    private const string Chat = @"C:\Apps\Chat\chat.exe", Updater = @"C:\Windows\System32\svchost.exe", Game = @"C:\Games\game.exe";
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    internal static IReadOnlyList<ProgramTraffic> Traffic() =>
    [
        new ProgramTraffic("Example Chat", Chat, [new Talk("203.0.113.5", 443, false), new Talk("203.0.113.6", 80, false), new Talk("192.168.1.20", 8009, true)]),
        new ProgramTraffic("Host Process", Updater, [new Talk("203.0.113.9", 443, false)]),
        new ProgramTraffic("System", string.Empty, [new Talk("192.168.1.30", 445, true)])
    ];

    /// <summary>A home where nearly everything can be said about.</summary>
    internal static DeviceScanSnapshot Scan()
    {
        var scan = SecurityPagesTests.Scan();
        scan.Coverage.Checks = [.. ScanCheckCatalog.All.Select(c => new CheckRecord { Id = c.Id, Title = c.Title, Area = c.Area, Outcome = CheckOutcome.Ok })];
        scan.Network = new NetworkInfo
        {
            Current = new CurrentNetwork { NetworkName = "Example Home", NetworkKey = "HOME", IsWifi = true, IsOwn = true, IsPublic = true, RouterAddress = "192.168.1.1" },
            Wifi = new WifiConnection { NetworkName = "Example Home", Lock = WifiLock.Wpa2, SignalPercent = 82, HasOpenTwin = true, HasOtherRouter = true },
            SavedWifis = [new SavedWifi { NetworkName = "Example Cafe", Lock = WifiLock.None, JoinsByItself = true }, new SavedWifi { NetworkName = "Example Home", Lock = WifiLock.Wpa2, JoinsByItself = true }],
            Lookups = new LookupSettings { IsAutomatic = true, HasChanged = true, Servers = [new LookupServer { ServerAddress = "192.168.1.1", Owner = "Your router", IsEncrypted = false }] },
            Proxy = new ProxySettings { ProxyAddress = "proxy.example.com:8080", HasChanged = true },
            Doors =
            [
                new FirewallDoor { Name = "Old Game", Program = @"C:\Games\old.exe", RuleIds = ["{00000000-0000-0000-0000-000000000001}", "{00000000-0000-0000-0000-000000000002}"], Openings = ["TCP, any port"], IsGone = true, IsOpenInPublic = true },
                new FirewallDoor { Name = "Example Chat", Program = Chat, RuleIds = ["{00000000-0000-0000-0000-000000000003}"], Openings = ["UDP, any port"], IsNew = true, IsOpenInPublic = true },
                new FirewallDoor { Name = "Example Files", Program = @"C:\Users\user\AppData\Local\files.exe", RuleIds = ["{00000000-0000-0000-0000-000000000004}"], Openings = ["TCP, port 8080"], IsInUserFolder = true }
            ],
            Guard = new NetworkGuard { IsPublicLocked = false, CutOff = [new CutOffProgram { Name = "game", Program = Game, RuleId = Core.Network.GuardRules.CutOffId(Game) }] },
            Router = new RouterInfo { DeviceName = "Example Router", Maker = "Example Networks", Model = "R1", OpensDoorsByItself = true, Doors = [new RouterDoor { Port = 3389, TargetPort = 3389, Protocol = "TCP", TargetAddress = "192.168.1.9", DoorName = "Remote", IsRisky = true }, new RouterDoor { Port = 6881, TargetPort = 6881, Protocol = "UDP", TargetAddress = "192.168.1.9" }] },
            Devices =
            [
                new NetworkDevice { DeviceName = "Example Router", Maker = "Example Networks", IpAddress = "192.168.1.1", HardwareAddress = "00:00:5E:00:53:01", IsRouter = true },
                new NetworkDevice { DeviceName = "DEMO-PC", IpAddress = "192.168.1.9", HardwareAddress = "00:00:5E:00:53:02", IsThisPc = true },
                new NetworkDevice { IpAddress = "192.168.1.20", HardwareAddress = "02:00:5E:00:53:03", HidesItsMaker = true, IsNew = true, FirstSeenUtc = DateTimeOffset.UtcNow },
                new NetworkDevice { IpAddress = "192.168.1.30", HardwareAddress = "00:00:5E:00:53:04", Maker = "Example Televisions", FirstSeenUtc = DateTimeOffset.UtcNow.AddDays(-20) }
            ]
        };
        DiagnosticRuleEngine.EvaluateNetworkAgain(scan);
        return scan;
    }

    /// <summary>The same home after everything was switched on.</summary>
    internal static DeviceScanSnapshot Protected()
    {
        var scan = Scan();
        scan.Network.Guard.BadNetworks = new BadNetworksState(1860, DateOnly.FromDateTime(DateTime.UtcNow));
        scan.Network.Guard.IsPublicLocked = true;
        scan.Network.Lookups = new LookupSettings { IsSafe = true, CanUndo = true, Servers = [new LookupServer { ServerAddress = "9.9.9.9", Owner = "Quad9", IsEncrypted = true }] };
        return scan;
    }

    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = new PageStage();
        List<Page> pages = [.. PageCrawler.Crawl(stage.NetworkPages, "network").Values];
        await stage.Network.LookAsync(CancellationToken.None);
        foreach (var scan in new[] { Scan(), Protected() })
        {
            stage.Show(scan);
            pages.AddRange(PageCrawler.Crawl(stage.NetworkPages, "network").Values);
        }

        return pages;
    }).GetAwaiter().GetResult();

    private Task Click(string path, string row) => _stage.At(path).Row(row)!.Button!.Command.ExecuteAsync(null);

    private Task Press(string path, string button) => _stage.At(path).Button(button)!.Command.ExecuteAsync(null);

    [Theory]
    [InlineData(1, "some seconds")]
    [InlineData(16, "about 1 minute")]
    [InlineData(60, "about 2 minutes")]
    public void ManyOldDoors_TakeMinutes_AndTheQuestionSaysSo(int rules, string expected) => Assert.Equal(expected, NetworkViewModel.TimeFor(rules));

    [Fact]
    public void Every_place_of_the_guide_is_there()
    {
        _stage.Show(Scan());
        var pages = PageCrawler.Crawl(_stage.NetworkPages, "network");
        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Network).Tabs, tab => Assert.Contains($"network/{tab.Key}", pages.Keys));
    }

    [Fact]
    public void Before_any_scan_nothing_is_called_safe_or_unsafe()
    {
        Assert.Equal("Not looked yet.", _stage.At("network").Lead);
        Assert.All(PageCrawler.Crawl(_stage.NetworkPages, "network").Values, p => Assert.NotEqual(PageIcon.Protected, p.Icon));
        Assert.Empty(_stage.At("network/attackers").Buttons);
    }

    [Fact]
    public void What_could_not_be_read_is_unknown_and_never_off()
    {
        var scan = Scan();
        scan.Network.Guard = new NetworkGuard();
        scan.Coverage.Checks.Single(c => c.Id == "network.guard").Outcome = CheckOutcome.CouldNotCheck;
        _stage.Show(scan);
        Assert.Equal("Unknown", _stage.At("network").Row(TabNames.KnownAttackers)!.Value);
        Assert.Equal("Unknown", _stage.At("network").Row(TabNames.PublicLock)!.Value);
    }

    [Fact]
    public async Task Each_protection_is_one_click_and_shows_when_it_is_on()
    {
        _stage.Show(Scan());
        foreach (var name in new[] { TabNames.KnownAttackers, TabNames.PublicLock, TabNames.WebsiteLookups }) await _stage.At("network").Row(name)!.Turn();
        Assert.Equal([$"{BrokerActionId.BlockBadNetworks}", $"{BrokerActionId.LockPublicNetworks}", $"{BrokerActionId.SafeLookupsOn}"], _stage.Did);

        _stage.Show(Protected());
        foreach (var name in new[] { TabNames.KnownAttackers, TabNames.PublicLock, TabNames.WebsiteLookups }) Assert.Equal(Tone.Good, _stage.At("network").Row(name)!.Tone);
        foreach (var path in new[] { "network/attackers", "network/public", "network/lookups" }) await _stage.At(path).Row(PageParts.TurnedOn)!.Turn();
        Assert.Equal([$"{BrokerActionId.UnblockBadNetworks}", $"{BrokerActionId.UnlockPublicNetworks}", $"{BrokerActionId.SafeLookupsOff}"], _stage.Did[3..]);
    }

    [Fact]
    public async Task The_list_of_attackers_can_be_read_and_asked_about_an_address()
    {
        Assert.Null(_stage.At("network/attackers").Row("The whole list")); // nothing is blocked, so there is no list here
        _stage.Show(Protected());
        var path = _stage.At("network/attackers").Row("The whole list")!.Path!;
        _stage.NetworkPages.Opened(path);
        await _stage.Network.ReadingBlocked;

        var page = _stage.At(path);
        Assert.Equal(("192.0.2.0/24", "256 addresses"), (page.Groups[0].Visible.First().Title, ((Row)page.Groups[0].Visible.First()).Value));
        page.Search!.Text = "198.51.100.77"; // somebody has an address and wants to know
        Assert.Equal(["198.51.100.0/24"], _stage.At(path).Groups[0].Visible.Select(r => r.Title));
        page.Search.Text = "203.0.113.9";
        Assert.Equal("Not on the list.", _stage.At(path).Groups[0].Visible.Single().Title);
    }

    [Fact]
    public async Task The_router_and_the_devices_are_only_shown_in_the_persons_own_network()
    {
        var scan = Scan();
        (scan.Network.Current!.IsOwn, scan.Network.Router, scan.Network.Devices) = (false, null, []);
        _stage.Show(scan);
        foreach (var path in new[] { "network/router", "network/devices" }) Assert.IsType<SwitchRow>(_stage.At(path).Row(SettingNames.OwnNetwork));

        Assert.IsType<SwitchRow>(_stage.At("network").Row(SettingNames.OwnNetwork)).IsOn = true;
        await Task.Yield();
        Assert.True(_stage.Db.IsOwnNetwork("HOME"));
        Assert.Contains("scan again", _stage.Did);

        _stage.Show(Scan());
        Assert.IsType<SwitchRow>(_stage.At("network").Row(SettingNames.OwnNetwork)).IsOn = false;
        Assert.False(_stage.Db.IsOwnNetwork("HOME"));
        Assert.Empty(_stage.Network.Now.Devices);
        Assert.Null(_stage.Network.Now.Router);
    }

    [Fact]
    public async Task A_known_device_is_no_longer_new_and_its_problem_is_gone()
    {
        _stage.Db.RememberNetwork(Scan().Network, DateTimeOffset.UtcNow.AddDays(-1)); // the first look, before the new device
        var scan = Scan();
        scan.Network.Devices[2].HardwareAddress = "02:00:5E:00:53:99";
        _stage.Db.RememberNetwork(scan.Network, DateTimeOffset.UtcNow);
        DiagnosticRuleEngine.EvaluateNetworkAgain(scan);
        _stage.Show(scan);
        Assert.Contains(scan.Findings, f => f.RuleId == "network.devices.new");

        await Click("network/devices", "Unnamed device");
        Assert.DoesNotContain(scan.Findings, f => f.RuleId == "network.devices.new");
        Assert.DoesNotContain(_stage.At("network/devices").Groups, g => g.Heading == "New");
        Assert.Same(scan, _stage.ShownAgain);
    }

    [Fact]
    public async Task Doors_of_programs_that_are_gone_close_with_one_permission()
    {
        _stage.Show(Scan());
        await Press("network/doors", ButtonNames.CloseOldDoors);
        Assert.Empty(_stage.Batches); // not agreed

        _stage.Agrees = true;
        await Press("network/doors", ButtonNames.CloseOldDoors);
        Assert.Equal([(BrokerActionId.TurnOffFirewallRule, "{00000000-0000-0000-0000-000000000001}"), (BrokerActionId.TurnOffFirewallRule, "{00000000-0000-0000-0000-000000000002}")], Assert.Single(_stage.Batches).Steps.Select(s => (s.Action, s.TargetId!)));
        Assert.Contains("Old Game", _stage.Asked!.WhatChanges, StringComparison.Ordinal);
        Assert.Contains("scan again", _stage.Did);
    }

    [Fact]
    public async Task One_door_of_a_program_that_is_there_can_be_closed_too()
    {
        _stage.Show(Scan());
        _stage.Agrees = true;
        await Press(_stage.At("network/doors").Row("Example Files")!.Path!, ButtonNames.CloseDoor);
        Assert.Equal(BrokerActionId.CloseFirewallDoor, Assert.Single(Assert.Single(_stage.Batches).Steps).Action);
    }

    [Fact]
    public async Task A_program_is_cut_off_from_its_page_but_never_a_part_of_Windows()
    {
        if (!OperatingSystem.IsWindows()) return; // only Windows can cut a program off
        _stage.Show(Scan());
        await _stage.Network.LookAsync(CancellationToken.None);
        _stage.Agrees = true;
        var live = _stage.At("network/live");

        await _stage.At(live.Row("Example Chat")!.Path!).Button(ButtonNames.CutOff)!.Command.ExecuteAsync(null);
        Assert.Equal((BrokerActionId.CutOffProgram, Chat), Assert.Single(Assert.Single(_stage.Batches).Steps.Select(s => (s.Action, s.TargetId!))));
        Assert.Null(_stage.At(live.Row("Host Process")!.Path!).Button(ButtonNames.CutOff));
        Assert.Null(_stage.At(live.Row("System")!.Path!).Button(ButtonNames.CutOff));

        await Click("network/live", "game");
        Assert.Equal(BrokerActionId.GiveProgramInternet, _stage.Batches[^1].Steps[0].Action);
        Assert.DoesNotContain("LocalGuard.CutOff", _stage.Asked!.Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Addresses_get_names_only_after_a_click()
    {
        _stage.Show(Scan());
        await _stage.Network.LookAsync(CancellationToken.None);
        var path = _stage.At("network/live").Row("Example Chat")!.Path!;
        Assert.NotNull(_stage.At(path).Row("203.0.113.5"));
        Assert.Empty(_stage.AskedNames);

        await Press(path, ButtonNames.FindNames);
        Assert.NotNull(_stage.At(path).Row("chat.example.com"));
    }

    [Fact]
    public async Task The_live_view_only_looks_while_it_is_open()
    {
        _stage.Network.Watch(true);
        _stage.Network.Watch(true);
        await WaitFor(() => _stage.Looks == 1);
        _stage.Network.Watch(false);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        Assert.Equal(1, _stage.Looks);
    }

    private static async Task WaitFor(Func<bool> isDone)
    {
        for (var i = 0; i < 100 && !isDone(); i++) await Task.Delay(20, TestContext.Current.CancellationToken);
        Assert.True(isDone());
    }

    [Fact]
    public async Task Forgetting_a_Wifi_asks_first_and_then_it_is_gone()
    {
        _stage.Show(Scan());
        await Click("network/saved", "Example Cafe");
        Assert.Empty(_stage.Forgotten);

        _stage.Agrees = true;
        await Click("network/saved", "Example Cafe");
        Assert.Equal(["Example Cafe"], _stage.Forgotten);
        Assert.Null(_stage.At("network/saved").Row("Example Cafe"));
        Assert.DoesNotContain(_stage.Network.Scan!.Findings, f => f.RuleId == "network.saved-wifi.open");
        Assert.Null(_stage.At("network/saved").Button(ButtonNames.ForgetOpenWifis));
    }

    [Fact]
    public async Task A_Wifi_that_is_still_there_is_not_called_forgotten()
    {
        _stage.Show(Scan());
        (_stage.Agrees, _stage.WhyNotForgotten) = (true, "Windows said no.");
        await Press("network/saved", ButtonNames.ForgetOpenWifis);
        Assert.NotNull(_stage.At("network/saved").Row("Example Cafe"));
        Assert.Contains(_stage.Did, d => d.Contains("Windows said no.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task What_changed_can_be_called_fine()
    {
        // Last time: another server found the websites, and the Wi-Fi came from another router
        var before = Scan().Network;
        (before.Wifi, before.Proxy, before.Lookups!.Servers[0].ServerAddress) = (null, new ProxySettings(), "203.0.113.53");
        _stage.Db.RememberNetwork(before, DateTimeOffset.UtcNow.AddDays(-2));
        before = Scan().Network;
        (before.Current!.NetworkKey, before.Proxy) = ("OLD", null);
        _stage.Db.RememberNetwork(before, DateTimeOffset.UtcNow.AddDays(-1));

        var scan = Scan();
        _stage.Db.RememberNetwork(scan.Network, DateTimeOffset.UtcNow);
        DiagnosticRuleEngine.EvaluateNetworkAgain(scan);
        Assert.Subset(scan.Findings.Select(f => f.RuleId).ToHashSet(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal) { "network.lookups.changed", "network.proxy.changed", "network.wifi.other-router" });
        _stage.Show(scan);
        await Press("network/lookups", ButtonNames.ThisIsFine);
        Assert.DoesNotContain(scan.Findings, f => f.RuleId is "network.lookups.changed" or "network.proxy.changed");
        await Press("network/wifi", ButtonNames.ThisIsFine);
        Assert.DoesNotContain(scan.Findings, f => f.RuleId == "network.wifi.other-router");
        Assert.Contains(scan.Findings, f => f.RuleId == "network.router.risky"); // the others stay
    }

    [Theory]
    [InlineData(BrokerActionId.BlockBadNetworks)]
    [InlineData(BrokerActionId.UnblockBadNetworks)]
    [InlineData(BrokerActionId.LockPublicNetworks)]
    [InlineData(BrokerActionId.UnlockPublicNetworks)]
    [InlineData(BrokerActionId.SafeLookupsOn)]
    [InlineData(BrokerActionId.SafeLookupsOff)]
    [InlineData(BrokerActionId.CutOffProgram)]
    [InlineData(BrokerActionId.GiveProgramInternet)]
    [InlineData(BrokerActionId.CloseFirewallDoor)]
    public void Every_change_is_explained_first(BrokerActionId action)
    {
        var question = Question.For(action, null, "reason");
        Assert.NotEqual("reason", question.WhatChanges);
        Assert.EndsWith("?", question.Title, StringComparison.Ordinal);
        Assert.True(question.Title.Split(' ').Length > 2, question.Title);
        Assert.NotEmpty(question.Undo);
        Assert.NotEqual("Continue", question.Verb);
    }
}
