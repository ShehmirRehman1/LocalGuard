using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What is new or different in a network is found by comparing with the time before, and stays until the person says that it is fine.</summary>
public sealed class NetworkMemoryTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-net-").FullName;
    private readonly LocalGuardDb _db;

    public NetworkMemoryTests() => _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    internal static NetworkInfo Home(params string[] devices) => new()
    {
        Current = new CurrentNetwork { NetworkName = "Example Home", NetworkKey = "HOME", IsWifi = true, IsOwn = true, RouterAddress = "192.168.1.1" },
        Wifi = new WifiConnection { NetworkName = "Example Home", Lock = WifiLock.Wpa2, HasOpenTwin = false },
        Lookups = new LookupSettings { IsAutomatic = true, Servers = [new LookupServer { ServerAddress = "192.168.1.1", Owner = "Your router" }] },
        Proxy = new ProxySettings(),
        Devices = [.. devices.Select(d => new NetworkDevice { HardwareAddress = d, IpAddress = "192.168.1.9", Maker = "Example" })]
    };

    private NetworkInfo Look(NetworkInfo network, int day = 0)
    {
        _db.RememberNetwork(network, Now.AddDays(day));
        return network;
    }

    [Fact]
    public void Only_a_device_that_comes_later_is_new_and_it_stays_new_until_the_person_knows_it()
    {
        Assert.All(Look(Home("AA", "BB")).Devices, d => Assert.False(d.IsNew));

        var second = Look(Home("AA", "CC"), 1);
        Assert.Equal([("AA", false, Now), ("CC", true, Now.AddDays(1))], second.Devices.Select(d => (d.HardwareAddress, d.IsNew, d.FirstSeenUtc!.Value)));
        Assert.True(Look(Home("AA", "CC"), 2).Devices[1].IsNew);

        _db.AcceptNetworkNews(NetworkNews.Devices, second, "CC");
        Assert.False(Look(Home("AA", "CC"), 3).Devices[1].IsNew);
    }

    [Fact]
    public void Nothing_about_devices_is_kept_for_a_network_that_is_not_the_persons_own()
    {
        var cafe = Home("AA");
        cafe.Current!.IsOwn = false;
        Look(cafe);
        Assert.Null(cafe.Devices[0].FirstSeenUtc);

        _db.SetOwnNetwork("HOME", isOwn: true);
        Assert.True(_db.IsOwnNetwork("HOME"));
        Look(Home("AA"));
        _db.SetOwnNetwork("HOME", isOwn: false);
        Assert.False(_db.IsOwnNetwork("HOME"));
        Assert.False(Look(Home("ZZ"), 1).Devices[0].IsNew); // the list of devices was forgotten too
        Assert.False(_db.IsOwnNetwork(null));
    }

    [Fact]
    public void A_new_door_is_told_but_not_the_ones_from_before_or_of_a_program_that_is_gone()
    {
        static NetworkInfo With(params (string Program, bool IsGone)[] doors) => new() { Doors = [.. doors.Select(d => new FirewallDoor { Program = d.Program, Name = d.Program, IsGone = d.IsGone })] };

        Assert.False(Look(With((@"C:\a.exe", false))).Doors[0].IsNew);
        var later = Look(With((@"C:\A.exe", false), (@"C:\b.exe", false), (@"C:\c.exe", true)), 1);
        Assert.Equal([false, true, false], later.Doors.Select(d => d.IsNew));

        _db.AcceptNetworkNews(NetworkNews.Doors, later);
        Assert.All(Look(With((@"C:\a.exe", false), (@"C:\b.exe", false)), 2).Doors, d => Assert.False(d.IsNew));
    }

    [Fact]
    public void A_first_door_after_an_empty_first_look_is_new()
    {
        Look(new NetworkInfo());
        Assert.True(Look(new NetworkInfo { Doors = [new FirewallDoor { Program = @"C:\a.exe" }] }, 1).Doors[0].IsNew);
    }

    [Fact]
    public void A_known_Wifi_name_with_a_weaker_lock_or_another_router_is_noticed_until_it_is_accepted()
    {
        Look(Home());
        var fake = Home();
        fake.Current!.NetworkKey = "OTHER";
        fake.Wifi!.Lock = WifiLock.None;
        Look(fake, 1);
        Assert.Equal((WifiLock.Wpa2, true), (fake.Wifi.StrongerLockBefore, fake.Wifi.HasOtherRouter));

        // Still so at the next look, because a fake one must not become the normal one by waiting
        var again = Home();
        again.Current!.NetworkKey = "OTHER";
        again.Wifi!.Lock = WifiLock.None;
        Look(again, 2);
        Assert.True(again.Wifi.HasOtherRouter);

        _db.AcceptNetworkNews(NetworkNews.Wifi, again);
        Look(again, 3);
        Assert.Equal((null, false), (again.Wifi.StrongerLockBefore, again.Wifi.HasOtherRouter));
    }

    [Fact]
    public void An_unknown_lock_is_never_called_weaker()
    {
        Look(Home());
        var now = Home();
        now.Wifi!.Lock = null;
        Assert.Null(Look(now, 1).Wifi!.StrongerLockBefore);

        var weak = Home();
        weak.Wifi!.Lock = WifiLock.Wpa;
        Assert.Equal(WifiLock.Wpa2, Look(weak, 2).Wifi!.StrongerLockBefore); // the look without an answer did not wipe the memory
    }

    [Fact]
    public void Changed_lookups_and_a_new_detour_are_noticed_but_not_when_LocalGuard_did_it()
    {
        Look(Home());
        var changed = Home();
        changed.Lookups!.Servers[0].ServerAddress = "203.0.113.5";
        changed.Proxy!.ProxyAddress = "203.0.113.6:8080";
        Look(changed, 1);
        Assert.True(changed.Lookups.HasChanged);
        Assert.True(changed.Proxy.HasChanged);

        var safe = Home();
        safe.Lookups = new LookupSettings { IsSafe = true, CanUndo = true, Servers = [new LookupServer { ServerAddress = "9.9.9.9" }] };
        Assert.False(Look(safe, 2).Lookups!.HasChanged);
        Assert.False(Look(Home(), 3).Lookups!.HasChanged); // and back again

        // Another network has other servers, which is normal
        var elsewhere = Home();
        elsewhere.Current!.NetworkKey = "OFFICE";
        elsewhere.Lookups!.Servers[0].ServerAddress = "10.0.0.1";
        Assert.False(Look(elsewhere, 4).Lookups!.HasChanged);
    }

    /// <summary>Routers that speak WPA2 and WPA3 change between them all the time, and a copy cannot use WPA2 without knowing the password.</summary>
    [Fact]
    public void A_Wifi_that_goes_from_WPA3_to_WPA2_is_no_fake()
    {
        var best = Home();
        best.Wifi!.Lock = WifiLock.Wpa3;
        Look(best);
        Assert.Null(Look(Home(), 1).Wifi!.StrongerLockBefore);

        var weak = Home();
        weak.Wifi!.Lock = WifiLock.EncryptedOpen;
        Assert.NotNull(Look(weak, 2).Wifi!.StrongerLockBefore);
    }

    [Fact]
    public void The_router_behind_a_cable_says_nothing_about_the_Wifi()
    {
        Look(Home());
        var both = Home();
        both.Current = new CurrentNetwork { NetworkName = "Office", NetworkKey = "OFFICE", IsWifi = false };
        Assert.False(Look(both, 1).Wifi!.HasOtherRouter);
        Assert.False(Look(Home(), 2).Wifi!.HasOtherRouter);
    }

    [Fact]
    public void A_chain_of_cafes_has_the_same_open_Wifi_with_another_router_everywhere()
    {
        Look(Cafe("ONE"));
        Assert.False(Look(Cafe("TWO"), 1).Wifi!.HasOtherRouter);

        static NetworkInfo Cafe(string router) => new() { Current = new CurrentNetwork { NetworkName = "Example Cafe", NetworkKey = router, IsWifi = true }, Wifi = new WifiConnection { NetworkName = "Example Cafe", Lock = WifiLock.None } };
    }

    /// <summary>Many providers give a home new IPv6 addresses every day. The router stays the same one.</summary>
    [Fact]
    public void Only_a_lookup_server_that_was_not_there_before_is_a_change()
    {
        const string nearby = "A device in your network";
        Assert.False(Look(With(("192.168.1.1", "Your router"), ("2001:db8:1:1::1", nearby))).Lookups!.HasChanged);
        Assert.False(Look(With(("192.168.1.1", "Your router"), ("2001:db8:2:9::1", nearby)), 1).Lookups!.HasChanged);
        Assert.False(Look(With(("192.168.1.1", "Your router")), 2).Lookups!.HasChanged);
        Assert.False(Look(With(), 3).Lookups!.HasChanged);
        Assert.True(Look(With(("192.168.1.1", "Your router"), ("2001:db8:2:9::66", nearby)), 4).Lookups!.HasChanged);
        Assert.True(Look(With(("192.168.1.1", "Your router"), ("2001:db8:77::1", string.Empty)), 5).Lookups!.HasChanged);

        static NetworkInfo With(params (string Address, string Owner)[] servers)
        {
            var home = Home();
            home.Lookups!.Servers = [.. servers.Select(s => new LookupServer { ServerAddress = s.Address, Owner = s.Owner })];
            return home;
        }
    }

    [Fact]
    public void An_update_of_an_app_that_keeps_each_version_in_its_own_folder_opens_no_new_door()
    {
        static NetworkInfo With(string program) => new() { Doors = [new FirewallDoor { Program = program, Name = "Example Chat" }] };

        Look(With(@"C:\Users\user\AppData\Local\Chat\app-1.0.9163\chat.exe"));
        Assert.False(Look(With(@"C:\Users\user\AppData\Local\Chat\app-1.0.9170\chat.exe"), 1).Doors[0].IsNew);
        Assert.True(Look(With(@"C:\Users\user\AppData\Local\Chat\app-1.0.9170\other.exe"), 2).Doors[0].IsNew);
        Assert.True(Look(With(@"C:\Users\user\AppData\Local\Other\app-1.0.9170\chat.exe"), 3).Doors[0].IsNew);
    }

    [Fact]
    public void This_PC_is_never_a_new_device_when_it_goes_from_Wifi_to_cable()
    {
        Look(Home("AA"));
        var cable = Home("AA", "BB");
        cable.Devices[1].IsThisPc = true;
        Assert.False(Look(cable, 1).Devices[1].IsNew);
    }

    [Fact]
    public void A_look_that_failed_does_not_make_everything_new_afterwards()
    {
        _db.RememberNetwork(Home(), Now, areDoorsKnown: false);
        var next = Home("AA", "BB");
        next.Doors = [new FirewallDoor { Program = @"C:\a.exe" }];
        Look(next, 1);
        Assert.All(next.Devices, d => Assert.False(d.IsNew));
        Assert.False(next.Doors[0].IsNew);
    }

    /// <summary>Everything that can be wrong with a network, at once.</summary>
    internal static NetworkInfo Troubled()
    {
        var network = Home("AA", "BB");
        network.Wifi!.Lock = WifiLock.None;
        network.Wifi.StrongerLockBefore = WifiLock.Wpa2;
        network.Wifi.HasOtherRouter = true;
        network.Wifi.HasOpenTwin = true;
        network.SavedWifis = [new SavedWifi { NetworkName = "Example Café", Lock = WifiLock.None, JoinsByItself = true }, new SavedWifi { NetworkName = "Example Home", Lock = WifiLock.Wpa2, JoinsByItself = true }];
        network.Lookups!.HasChanged = true;
        network.Proxy = new ProxySettings { ProxyAddress = "203.0.113.6:8080", HasChanged = true };
        network.Doors =
        [
            new FirewallDoor { Name = "Old Game", Program = @"C:\Games\Old\old.exe", RuleIds = ["{00000000-0000-0000-0000-000000000001}", "{00000000-0000-0000-0000-000000000002}"], Openings = ["TCP, every port"], IsGone = true, IsOpenInPublic = true },
            new FirewallDoor { Name = "New Tool", Program = @"C:\Users\user\AppData\Local\Tool\tool.exe", RuleIds = ["{00000000-0000-0000-0000-000000000003}"], Openings = ["UDP, every port"], IsNew = true, IsInUserFolder = true },
            new FirewallDoor { Name = "Example Server", Program = @"C:\Program Files\Server\server.exe", RuleIds = ["{00000000-0000-0000-0000-000000000004}"], Openings = ["TCP, port 8080"] }
        ];
        network.Guard = new NetworkGuard { IsPublicLocked = false, BadNetworks = new BadNetworksState(1860, DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-45)), CutOff = [new CutOffProgram { Name = "chatty", Program = @"C:\Program Files\Chatty\chatty.exe", RuleId = "LocalGuard.CutOff.0123456789ABCDEF" }] };
        network.Router = new RouterInfo { DeviceName = "Example Router", Maker = "Example Inc.", Model = "X1", OpensDoorsByItself = true, Doors = [new RouterDoor { Port = 3389, Protocol = "TCP", TargetAddress = "192.168.1.9", TargetPort = 3389, IsRisky = true }] };
        network.Devices[1].IsNew = true;
        return network;
    }

    [Fact]
    public void Every_problem_of_a_network_becomes_one_item_that_leads_to_its_page_and_keeps_names_out()
    {
        var scan = new DeviceScanSnapshot { Network = Troubled() };
        (scan.OverallStatus, scan.Findings) = DiagnosticRuleEngine.Evaluate(scan);

        var found = scan.Findings.Where(f => f.RuleId.StartsWith("network.", StringComparison.Ordinal)).ToList();
        Assert.Equal(
        [
            "network.devices.new", "network.doors.gone", "network.doors.new", "network.guard.old-list", "network.lookups.changed", "network.proxy.changed", "network.router.risky", "network.saved-wifi.open",
            "network.wifi.other-router", "network.wifi.twin", "network.wifi.weaker"
        ], found.Select(f => f.RuleId).Order(StringComparer.Ordinal)); // no password is already part of "weaker"

        var todo = TodoList.Build(scan, null).Items.Where(i => i.Id.StartsWith("network.", StringComparison.Ordinal)).ToList();
        Assert.Equal(found.Count, todo.Count);
        Assert.All(todo, i => Assert.Equal(ScreenNames.Network, i.About));
        Assert.All(todo, i => Assert.NotNull(i.Place?.Path));
        Assert.All(found, f => Assert.DoesNotContain("Example Home", $"{f.Title}{f.PlainSummary}{f.TechnicalDetails}{f.Recommendation}", StringComparison.Ordinal));
        Assert.All(found, f => Assert.Contains(ScanCheckCatalog.All, c => c.Rules.Any(r => f.RuleId.StartsWith(r, StringComparison.Ordinal))));
    }

    [Fact]
    public void A_calm_network_has_no_problem_and_unknown_is_not_a_problem()
    {
        var calm = new DeviceScanSnapshot { Network = Home("AA") };
        var unknown = new DeviceScanSnapshot { Network = new NetworkInfo { Wifi = new WifiConnection(), Guard = new NetworkGuard { IsPublicLocked = null } } };
        Assert.DoesNotContain(DiagnosticRuleEngine.Evaluate(calm).Findings, f => f.RuleId.StartsWith("network.", StringComparison.Ordinal));
        Assert.DoesNotContain(DiagnosticRuleEngine.Evaluate(unknown).Findings, f => f.RuleId.StartsWith("network.", StringComparison.Ordinal));
    }

    [Fact]
    public void A_report_hides_the_names_and_addresses_of_the_network()
    {
        var scan = new DeviceScanSnapshot { Network = Troubled() };
        scan.Network.Devices[0].DeviceName = "Anna's Phone";
        scan.Network.Devices[0].HardwareAddress = "3C:22:FB:01:02:03";
        scan.Network.Devices[0].IpAddress = "10.0.0.17";
        scan.Network.Router!.Doors[0].DoorName = "Anna's Phone";
        (scan.OverallStatus, scan.Findings) = DiagnosticRuleEngine.Evaluate(scan);

        var text = FullReport.Build(ReportData.Create(scan, [])).ToJsonString();

        foreach (var secret in new[] { "Anna", "3C:22:FB", "10.0.0.17", "192.168.1.", "Example Home", "Example Caf", "Example Router", "\"HOME\"" }) Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        Assert.Contains("Quill", FullReport.Build(ReportData.Create(new DeviceScanSnapshot { Network = new NetworkInfo { Doors = [new FirewallDoor { Name = "Quill" }] } }, [])).ToJsonString(), StringComparison.Ordinal);
    }
}
