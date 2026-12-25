using System.Text;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Security;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The rules behind the network protection, without Windows and without a network.</summary>
public sealed class NetworkCoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <summary>A list as Spamhaus writes it: one line for each network, and a last line about the list.</summary>
    internal static string ListOf(IEnumerable<string> networks, DateTimeOffset? made = null, int? records = null)
    {
        var all = networks.ToList();
        var text = new StringBuilder();
        foreach (var n in all) text.Append("{\"cidr\":\"").Append(n).Append("\",\"sblid\":\"SBL1\",\"rir\":\"test\"}\n");
        return text.Append(System.Globalization.CultureInfo.InvariantCulture, $"{{\"type\":\"metadata\",\"timestamp\":{(made ?? Now.AddHours(-5)).ToUnixTimeSeconds()},\"size\":1,\"records\":{records ?? all.Count},\"copyright\":\"(c) 2026 The Spamhaus Project SLU\",\"terms\":\"https://www.spamhaus.org/drop/terms/\"}}\n").ToString();
    }

    internal static IEnumerable<string> Many(int count = 600) => Enumerable.Range(0, count).Select(i => $"45.{i / 256}.{i % 256}.0/24");
    internal static readonly string[] Six = [.. Enumerable.Range(1, 30).Select(i => $"2a0f:{i:x}::/32")];

    [Fact]
    public void Old_versions_of_one_program_that_is_gone_are_one_door()
    {
        if (!OperatingSystem.IsWindows()) return; // the paths in it are those of Windows
        static string Rule(string version) => $@"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Example\{version}\chat.exe|Name=Example Chat|";
        var rules = new Dictionary<string, string>(StringComparer.Ordinal) { ["{1}"] = Rule("1.0"), ["{2}"] = Rule("2.0"), ["{3}"] = Rule("3.0") };

        var (doors, _) = FirewallDoors.Read(rules, p => !p.Contains("3.0", StringComparison.Ordinal));

        Assert.Equal(2, doors.Count);
        Assert.Equal(["{1}", "{2}"], Assert.Single(doors, d => d.IsGone).RuleIds);
        Assert.Equal(["{3}"], Assert.Single(doors, d => !d.IsGone).RuleIds);
    }

    [Fact]
    public void A_good_list_of_attackers_is_read_with_its_date_and_its_copyright()
    {
        var list = BadNetworkList.Read(ListOf(Many()), ListOf(Six), Now, out var problem);

        Assert.Equal(string.Empty, problem);
        Assert.Equal(630, list!.Networks.Count);
        Assert.Equal(Now.AddHours(-5).Date, list.MadeUtc.Date);
        Assert.Equal("(c) 2026 The Spamhaus Project SLU", list.Copyright);
    }

    [Theory]
    [InlineData("192.168.0.0/16")] // the home network
    [InlineData("10.1.0.0/16")]
    [InlineData("127.0.0.0/8")]
    [InlineData("9.9.9.0/24")] // the safer lookups
    [InlineData("8.8.0.0/16")]
    [InlineData("0.0.0.0/0")]
    [InlineData("64.0.0.0/6")] // far too big
    [InlineData("224.0.0.0/8")]
    [InlineData("45.1.2.3")]
    [InlineData("45.1.2.0/24,LocalSubnet")]
    [InlineData("Any")]
    [InlineData("45.1.2.0/33")]
    [InlineData("::/0")]
    [InlineData("2620:fe::/48")]
    [InlineData("fe80::/10")]
    public void One_dangerous_entry_spoils_the_whole_list(string entry)
    {
        Assert.Null(BadNetworkList.Read(ListOf(Many().Append(entry)), ListOf(Six), Now, out var problem));
        Assert.NotEqual(string.Empty, problem);
    }

    [Fact]
    public void A_list_that_is_cut_off_old_too_short_or_no_list_is_refused()
    {
        var good = ListOf(Many());
        string?[] bad =
        [
            BadNetworkList.Read(good[..(good.Length / 2)], ListOf(Six), Now, out var cut)?.Copyright, cut,
            BadNetworkList.Read(ListOf(Many(), records: 700), ListOf(Six), Now, out var wrongCount)?.Copyright, wrongCount,
            BadNetworkList.Read(ListOf(Many(), Now.AddDays(-20)), ListOf(Six), Now, out var old)?.Copyright, old,
            BadNetworkList.Read(ListOf(Many(5)), ListOf(Six), Now, out var few)?.Copyright, few,
            BadNetworkList.Read("<html>Blocked</html>", ListOf(Six), Now, out var page)?.Copyright, page,
            BadNetworkList.Read(ListOf(Enumerable.Range(1, 200).Select(i => $"{(i < 9 ? 11 : 20) + i % 9}.0.0.0/8")), ListOf(Six), Now, out var half)?.Copyright, half
        ];

        for (var i = 0; i < bad.Length; i += 2)
        {
            Assert.Null(bad[i]);
            Assert.NotEqual(string.Empty, bad[i + 1]);
        }
    }

    [Fact]
    public void The_blocked_networks_are_read_from_the_rules_as_people_write_them()
    {
        var rules = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [GuardRules.BadNetworksName("In", 1)] = "v2.33|Action=Block|Active=TRUE|Dir=In|RA4=192.0.2.0/255.255.255.0|RA4=198.51.100.0/24|RA6=2001:db8::/32|Name=x|",
            [GuardRules.BadNetworksName("Out", 1)] = "v2.33|Action=Block|Active=TRUE|Dir=Out|RA4=192.0.2.0/255.255.255.0|Name=x|",
            [GuardRules.BadNetworksName("In", 2)] = "v2.33|Action=Block|Active=TRUE|Dir=In|RA4=203.0.113.7|Name=x|",
            ["{somebody-else}"] = "v2.33|Action=Block|Active=TRUE|Dir=In|RA4=10.0.0.0/8|Name=y|"
        };
        Assert.Equal(["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32", "203.0.113.7/32"], GuardRules.ReadBlockedNetworks(rules).Select(n => n.ToString()));
    }

    [Fact]
    public void The_note_on_the_rules_tells_how_many_networks_are_blocked_and_from_when_the_list_is()
    {
        var list = BadNetworkList.Read(ListOf(Many()), ListOf(Six), Now, out _)!;
        var rules = GuardRules.PartsOf(list.Networks).SelectMany((_, i) => new[] { "In", "Out" }.Select(way => KeyValuePair.Create(GuardRules.BadNetworksName(way, i + 1), Rule("Block", way, list.NoteFor(i + 1))))).ToDictionary(StringComparer.Ordinal);

        var state = GuardRules.ReadBadNetworks(rules);

        Assert.Equal(630, state!.Count);
        Assert.Equal(new DateOnly(2026, 12, 24), state.ListDate);
        Assert.Contains("The Spamhaus Project", rules.Values.First(), StringComparison.Ordinal);

        // Somebody removed one, turned one off, or made it let through: then it does not say "on"
        Assert.Null(GuardRules.ReadBadNetworks(rules.Skip(1).ToDictionary(StringComparer.Ordinal)));
        Assert.Null(GuardRules.ReadBadNetworks(Changed("|Active=TRUE|", "|Active=FALSE|")));
        Assert.Null(GuardRules.ReadBadNetworks(Changed("|Action=Block|", "|Action=Allow|")));
        Assert.Null(GuardRules.ReadBadNetworks(new Dictionary<string, string>(StringComparer.Ordinal)));

        Dictionary<string, string> Changed(string from, string to) => rules.Select((r, i) => i == 0 ? KeyValuePair.Create(r.Key, r.Value.Replace(from, to, StringComparison.Ordinal)) : r).ToDictionary(StringComparer.Ordinal);
    }

    private static string Rule(string action, string way, string note, string app = "", string more = "") =>
        $"v2.33|Action={action}|Active=TRUE|Dir={way}|{(app.Length > 0 ? $"App={app}|" : string.Empty)}{more}Name=LocalGuard|Desc={note}|";

    [Theory]
    [InlineData(@"C:\Program Files\Example\example.exe", true)]
    [InlineData(@"C:\Users\Example Person\AppData\Local\Example\app.exe", true)]
    [InlineData(@"C:\Windows\System32\svchost.exe", false)]
    [InlineData(@"C:\Program Files\Windows Defender\MsMpEng.exe", false)]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", false)]
    [InlineData(@"C:\Program Files\LocalGuard\LocalGuard.exe", false)]
    [InlineData(@"C:\Program Files\Example\..\Example\example.exe", false)]
    [InlineData(@"\\server\share\example.exe", false)]
    [InlineData(@"C:\Program Files\Example\example.dll", false)]
    [InlineData(@"C:\Program Files\Example\*.exe", false)]
    [InlineData(@"%ProgramFiles%\Example\example.exe", false)]
    [InlineData(@"C:\100%\example.exe", false)]
    [InlineData("example.exe", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_a_plain_program_that_Windows_does_not_need_can_be_cut_off(string? program, bool isAllowed)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(isAllowed, GuardRules.WhyNotCutOff(program, @"C:\Program Files\LocalGuard") is null);
    }

    [Fact]
    public void A_program_that_is_cut_off_is_known_by_its_two_rules()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string program = @"C:\Program Files\Example\example.exe";
        var id = GuardRules.CutOffId(program);
        Assert.Equal(id, GuardRules.CutOffId(program.ToUpperInvariant()));
        Assert.True(GuardRules.IsCutOffId(id));
        Assert.False(GuardRules.IsCutOffId("LocalGuard.CutOff.*"));
        Assert.False(GuardRules.IsCutOffId("{5D8B0F0F-1111-2222-3333-444455556666}"));

        var rules = new Dictionary<string, string>(StringComparer.Ordinal) { [$"{id}.Out"] = Rule("Block", "Out", "x", program), [$"{id}.In"] = Rule("Block", "In", "x", program) };
        var off = Assert.Single(GuardRules.ReadCutOff(rules, _ => false));
        Assert.Equal((id, program, "example", false), (off.RuleId, off.Program, off.Name, off.IsGone));

        rules.Remove($"{id}.Out");
        Assert.Empty(GuardRules.ReadCutOff(rules, _ => false)); // without this rule the program is back online
    }

    [Fact]
    public void Doors_are_listed_once_for_each_program_and_say_what_is_true()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string here = @"C:\Program Files\Example\example.exe", gone = @"C:\Users\Example\AppData\Local\Old\old.exe";
        var rules = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["{00000000-0000-0000-0000-000000000001}"] = $"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|App={here}|Name=Example|",
            ["{00000000-0000-0000-0000-000000000002}"] = $"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Public|App={here}|Name=Example|",
            ["{00000000-0000-0000-0000-000000000003}"] = $"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8080|App={gone}|Name=old.exe|",
            ["{00000000-0000-0000-0000-000000000004}"] = $"v2.33|Action=Allow|Active=FALSE|Dir=In|App={gone}|Name=off|",
            ["{00000000-0000-0000-0000-000000000005}"] = $"v2.33|Action=Allow|Active=TRUE|Dir=Out|App={here}|Name=out|",
            ["{00000000-0000-0000-0000-000000000006}"] = $"v2.33|Action=Block|Active=TRUE|Dir=In|App={here}|Name=block|",
            ["CoreNet-1"] = @"v2.33|Action=Allow|Active=TRUE|Dir=In|App=%SystemRoot%\system32\svchost.exe|Name=@FirewallAPI.dll,-25000|",
            ["Store"] = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=@{Example_1.0?ms-resource://x}|AppPkgId=S-1-15-2-1|",
            ["{00000000-0000-0000-0000-000000000007}"] = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=5000|Name=My server|"
        };

        var (doors, ofWindows) = FirewallDoors.Read(rules, p => p == gone);

        Assert.Equal(2, ofWindows);
        Assert.Equal(3, doors.Count);
        var example = doors.Single(d => d.Name == "Example");
        Assert.Equal((2, false, true, false), (example.RuleIds.Count, example.IsGone, example.IsOpenInPublic, example.IsInUserFolder));
        Assert.Equal(["TCP, every port", "UDP, every port"], example.Openings);
        var old = doors.Single(d => d.IsGone);
        Assert.Equal(("old", true, true), (old.Name, old.IsInUserFolder, old.IsOpenInPublic)); // no profile means all
        Assert.Equal(["TCP, port 8080"], old.Openings);
        Assert.Equal(string.Empty, doors.Single(d => d.Name == "My server").Program);
    }

    [Theory]
    [InlineData("9.9.9.9", "Quad9")]
    [InlineData("2620:fe::fe", "Quad9")]
    [InlineData("1.1.1.1", "Cloudflare")]
    [InlineData("8.8.4.4", "Google")]
    [InlineData("192.168.1.1", "Your router")]
    [InlineData("fe80::1", "Your router")]
    [InlineData("10.0.0.7", "A device in your network")]
    [InlineData("203.0.113.5", "")]
    public void The_owner_of_a_lookup_server_is_named_only_when_it_is_known(string address, string owner) =>
        Assert.Equal(owner, SafeLookups.OwnerOf(address, ["192.168.1.1", "fe80::1"]));

    [Fact]
    public void A_server_beside_this_PC_is_in_its_network_also_with_an_address_of_the_internet() =>
        Assert.Equal("A device in your network", SafeLookups.OwnerOf("2001:db8:1:1::1", [], [System.Net.IPNetwork.Parse("2001:db8:1:1::/64")]));

    [Theory]
    [InlineData(1, null, null, 1, true)]
    [InlineData(1, null, null, 0, false)]
    [InlineData(0, null, null, 1, false)] // the firewall is off, so nothing is locked
    [InlineData(1, 0, null, 1, false)]
    [InlineData(1, null, 1, 0, true)] // a company locked it
    [InlineData(null, null, null, 1, null)]
    public void The_public_lock_counts_only_while_the_firewall_is_on(int? isOn, int? companyIsOn, int? companyLock, int ownLock, bool? expected) =>
        Assert.Equal(expected, GuardRules.ReadPublicLock((key, name) => (key.Contains("Policies", StringComparison.Ordinal), name) switch
        {
            (false, "EnableFirewall") => isOn, (true, "EnableFirewall") => companyIsOn, (true, _) => companyLock, _ => ownLock
        }));

    [Theory]
    [InlineData("<e><errorCode>713</errorCode></e>", true)]
    [InlineData("<e><errorCode>714</errorCode></e>", true)]
    [InlineData("<e><errorCode>606</errorCode></e>", false)] // not allowed to ask
    [InlineData("", false)]
    public void Only_a_clear_answer_means_that_a_router_has_no_more_doors(string answer, bool isEnd) => Assert.Equal(isEnd, RouterAnswers.IsEndOfDoors(answer));

    [Theory]
    [InlineData(1, 0, WifiLock.None)]
    [InlineData(1, 1, WifiLock.Wep)]
    [InlineData(3, 2, WifiLock.Wpa)]
    [InlineData(4, 4, WifiLock.Wpa)]
    [InlineData(7, 4, WifiLock.Wpa2)]
    [InlineData(6, 4, WifiLock.Wpa2)]
    [InlineData(7, 2, WifiLock.Wpa)] // WPA2 with the broken cipher of WPA
    [InlineData(9, 4, WifiLock.Wpa3)]
    [InlineData(10, 4, WifiLock.EncryptedOpen)]
    [InlineData(99, 4, null)]
    public void Windows_numbers_become_the_lock_of_a_Wifi(int signIn, int cipher, WifiLock? expected) => Assert.Equal(expected, WifiLocks.From(signIn, cipher));

    [Theory]
    [InlineData("open", "none", WifiLock.None)]
    [InlineData("open", "WEP", WifiLock.Wep)]
    [InlineData("WPA2PSK", "AES", WifiLock.Wpa2)]
    [InlineData("WPA2PSK", "TKIP", WifiLock.Wpa)]
    [InlineData("WPA3SAE", "AES", WifiLock.Wpa3)]
    [InlineData("OWE", "AES", WifiLock.EncryptedOpen)]
    [InlineData("something new", "AES", null)]
    public void A_saved_Wifi_tells_its_lock_and_whether_it_joins_by_itself(string signIn, string cipher, WifiLock? expected)
    {
        var xml = $"""<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Example</name><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>{signIn}</authentication><encryption>{cipher}</encryption></authEncryption></security></MSM></WLANProfile>""";
        var saved = WifiLocks.ReadProfile("Example", xml)!;
        Assert.Equal((expected, true), (saved.Lock, saved.JoinsByItself));
        Assert.Null(WifiLocks.ReadProfile("Example", "not xml"));
    }

    [Fact]
    public void A_router_is_read_only_when_it_speaks_for_itself()
    {
        const string page = """
            <?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>Example Router</friendlyName><manufacturer>Example Inc.</manufacturer><modelName>X1</modelName><modelNumber>2</modelNumber>
            <deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>
            """;
        var router = RouterAnswers.ReadDescription(page, new Uri("http://192.168.1.1:5000/root.xml"))!;
        Assert.Equal(("Example Router", "Example Inc.", "X1 2"), (router.DeviceName, router.Maker, router.Model));
        Assert.Equal(new Uri("http://192.168.1.1:5000/ctl/IPConn"), router.Control);

        // An address outside the router would send LocalGuard somewhere else
        var elsewhere = RouterAnswers.ReadDescription(page.Replace("/ctl/IPConn", "http://203.0.113.9/x", StringComparison.Ordinal), new Uri("http://192.168.1.1:5000/root.xml"))!;
        Assert.Null(elsewhere.Control);
        Assert.Null(RouterAnswers.ReadDescription("<!DOCTYPE a [<!ENTITY b \"c\">]><root>&b;</root>", new Uri("http://192.168.1.1/")));

        const string mapping = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>3389</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>Example</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>""";
        var door = RouterAnswers.ReadDoor(mapping)!;
        Assert.Equal((3389, "TCP", "192.168.1.20", 3389, "Example", true), (door.Port, door.Protocol, door.TargetAddress, door.TargetPort, door.DoorName, door.IsRisky));
        Assert.Null(RouterAnswers.ReadDoor(mapping.Replace("<NewEnabled>1", "<NewEnabled>0", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("00:00:0C:11:22:33", "Cisco")]
    [InlineData("B8-27-EB-11-22-33", "Raspberry Pi")]
    [InlineData("DA:A1:19:11:22:33", "")] // made up by the device itself
    public void The_maker_of_a_device_comes_from_its_hardware_address(string address, string maker)
    {
        if (maker.Length == 0) Assert.Equal(string.Empty, HardwareMakers.Find(address));
        else Assert.Contains(maker, HardwareMakers.Find(address), StringComparison.OrdinalIgnoreCase);
        Assert.Equal(maker.Length == 0, HardwareMakers.IsMadeUp(address));
    }
}
