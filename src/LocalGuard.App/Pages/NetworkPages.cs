using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.Pages;

/// <summary>Network: what gets blocked, the network this PC is in, and which programs use it.</summary>
public sealed partial class NetworkPages : IPageSource
{
    public const string Root = "network";

    /// <summary>While this page or a page below it is open, the connections are looked at again and again.</summary>
    public const string Live = "network/live";
    private const string OneProgram = Live + "/";
    private const string Door = "network/door/";
    private const string Device = "network/device/";
    private const string Port = "network/port/";
    private const string NotKnown = "Unknown";
    private const string NotLooked = "Not looked yet.";

    private readonly NetworkViewModel _network;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly Func<string, IReadOnlyList<Group>> _problems;

    /// <param name="problems">The open problems of a part of the app, as on Home.</param>
    public NetworkPages(NetworkViewModel network, AppPictures pictures, Shell shell, Func<string, IReadOnlyList<Group>> problems)
    {
        (_network, _pictures, _shell, _problems) = (network, pictures, shell, problems);
        network.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    private NetworkInfo Now => _network.Now;
    private bool WasScanned => _network.Scan is not null;

    public IEnumerable<Thing> Things => Now.Devices.Index().Where(d => d.Item.DeviceName.Length > 0).Select(d => new Thing(d.Item.DeviceName, TabNames.Devices, $"{Device}{d.Index}", PageIcon.Devices))
        .Concat(Now.Doors.Index().Where(d => !d.Item.IsGone).Select(d => new Thing(d.Item.Name, TabNames.OpenDoors, $"{Door}{d.Index}", PageIcon.Door)));

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "network/attackers" => Attackers(),
        "network/public" => PublicLock(),
        "network/lookups" => Lookups(),
        "network/wifi" => ThisWifi(),
        "network/router" => Router(),
        "network/devices" => Devices(),
        Live => OnlineNow(),
        "network/doors" => Doors(),
        "network/programs" => WaitingPrograms(),
        "network/saved" => SavedWifis(),
        _ when After(path, OneProgram) is { } id => ProgramPage(id),
        _ when After(path, Door) is { } n => At(Now.Doors, n, DoorPage),
        _ when After(path, Device) is { } n => At(Now.Devices, n, DevicePage),
        _ when After(path, Port) is { } n => At(Listeners, n, PortPage),
        _ => null
    };

    private static string? After(string path, string start) => path.StartsWith(start, StringComparison.Ordinal) ? path[start.Length..] : null;

    /// <summary>The page of one entry of a list. A new scan can have fewer.</summary>
    private static Page At<T>(List<T> all, string number, Func<T, Page> describe) =>
        int.TryParse(number, out var i) && i >= 0 && i < all.Count ? describe(all[i]) : PageParts.Gone("It is no longer there");

    private bool IsUnknown(string fact) => _network.Scan is not { } scan || scan.Coverage.WhyUnknown(fact) is not null;

    private string Counted(string fact, int count, string none) => count > 0 ? $"{count}" : IsUnknown(fact) ? NotKnown : none;

    // ---- the first page

    private Page Hub()
    {
        if (!WasScanned) return new Page { Kind = PageKind.Hub, Title = ScreenNames.Network, Lead = _shell.Lead(NotLooked), Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Rescan)) };

        List<Group> groups = [.. _problems(ScreenNames.Network)];
        var problems = groups.Sum(g => g.Count);
        groups.Add(new Group("Protection",
        [
            Protection("attackers", TabNames.KnownAttackers, PageIcon.Block, AreAttackersBlocked, ButtonNames.BlockAttackers, _network.BlockAttackersAsync),
            Protection("public", TabNames.PublicLock, PageIcon.Permission, IsPublicLocked, ButtonNames.TurnOn, () => _network.LockPublicAsync(true)),
            Protection("lookups", TabNames.WebsiteLookups, PageIcon.Web, Now.Lookups?.IsSafe, ButtonNames.TurnOn, () => _network.UseSafeLookupsAsync(true))
        ]));
        if (Now.Current is { } here)
        {
            groups.Add(new Group(here.NetworkName.Length > 0 ? here.NetworkName : "This network",
            [
                .. here.NetworkKey is null ? [] : new Row[] { OwnSwitch() },
                .. here.IsWifi ? [new Row("wifi", TabNames.ThisWifi) { Icon = PageIcon.Network, Value = Now.Wifi?.Lock is { } kind ? WifiLocks.Describe(kind) : NotKnown, Tone = Now.Wifi?.Lock is WifiLock.None or WifiLock.Wep or WifiLock.Wpa ? Tone.Wait : Tone.Quiet, Path = "network/wifi" }] : Array.Empty<Row>(),
                new Row("router", TabNames.YourRouter) { Icon = PageIcon.Router, Value = !here.IsOwn ? string.Empty : Now.Router is not { } router ? "No answer" : router.Doors.Count > 0 ? Words.Count(router.Doors.Count, "door") : "No open door", Path = "network/router" },
                new Row("devices", TabNames.Devices) { Icon = PageIcon.Devices, Value = here.IsOwn ? Counted("Network.Devices", Now.Devices.Count, NotKnown) : string.Empty, Path = "network/devices" }
            ]));
        }

        var waiting = Listeners.Where(l => l.IsExposedExternally && !WindowsParts.Has(l.ProcessName)).DistinctBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).Count();
        groups.Add(new Group("This PC",
        [
            new Row("live", TabNames.OnlineNow) { Icon = PageIcon.Live, Value = Now.Guard.CutOff.Count > 0 ? $"{Now.Guard.CutOff.Count} cut off" : string.Empty, Path = Live },
            new Row("doors", TabNames.OpenDoors) { Icon = PageIcon.Door, Value = Counted("Network.Doors", Now.Doors.Count, "None"), Path = "network/doors" },
            new Row("programs", TabNames.NetworkAccess) { Icon = PageIcon.Time, Value = Counted("SecurityPosture.NetworkListeners", waiting, Listeners.Exists(l => l.IsExposedExternally) ? "Only Windows" : "None"), Path = "network/programs" },
            new Row("saved", TabNames.SavedWifis) { Icon = PageIcon.List, Value = Counted("Network.SavedWifis", Now.SavedWifis.Count, "None"), Path = "network/saved" }
        ]));
        return new Page { Kind = PageKind.Hub, Title = ScreenNames.Network, Groups = groups, Lead = _shell.Lead(problems > 0 ? $"{Words.Count(problems, "thing")} to look at." : Now.Current is null ? "Not connected." : string.Empty), Buttons = _shell.Buttons() };
    }

    private bool? AreAttackersBlocked => IsUnknown("Network.Guard") ? null : Now.Guard.BadNetworks is not null;
    private bool? IsPublicLocked => IsUnknown("Network.Guard") ? null : Now.Guard.IsPublicLocked;

    private Row Protection(string id, string title, PageIcon icon, bool? isOn, string verb, Func<Task> turnOn) => new(id, title)
    {
        Icon = icon, Path = $"network/{id}", Value = isOn switch { true => "On", false => string.Empty, null => NotKnown }, Tone = isOn == true ? Tone.Good : Tone.Quiet,
        Button = isOn == false ? _shell.RowButton(verb, turnOn) : null
    };

    private SwitchRow OwnSwitch() => new("own", SettingNames.OwnNetwork, Now.Current is { IsOwn: true }, isOn => _ = _network.SetOwnAsync(isOn));

    // ---- what gets blocked

    private static Group WhatItDoes(string text) => new("What it does", [new TextRow("does", text)]);

    private static Group MayStop(string text) => new("What may stop working", [new TextRow("may", text)]);

    private static Page Unknown(PageIcon icon, string title) => new() { Kind = PageKind.One, Icon = icon, Title = title, Lead = NotLooked };

    private Page Attackers()
    {
        if (!WasScanned) return Unknown(PageIcon.Block, TabNames.KnownAttackers);
        List<Group> groups = [];
        var state = Now.Guard.BadNetworks;
        if (state is not null)
        {
            groups.Add(new Group(string.Empty,
            [
                PageParts.Fact("Blocked networks", state.Count.ToString("N0", CultureInfo.CurrentCulture)),
                PageParts.Fact("List from", Details.Day(new DateTimeOffset(state.ListDate.ToDateTime(TimeOnly.MinValue))), state.IsOld(DateTimeOffset.UtcNow) ? Tone.Wait : Tone.Quiet)
            ]));
        }

        groups.Add(WhatItDoes("Some parts of the internet belong to criminals. Windows lets nothing from there in, and lets no program here talk to them. It works while LocalGuard is closed."));
        groups.Add(new Group("Who makes the list", [_shell.Web("maker", "Spamhaus", BadNetworkList.HomePage)]));
        return new Page
        {
            Kind = PageKind.One, Groups = groups, Icon = AreAttackersBlocked == true ? PageIcon.Protected : PageIcon.Block,
            Title = AreAttackersBlocked switch { true => "Known attackers are blocked", false => "Known attackers are not blocked", null => TabNames.KnownAttackers },
            Lead = _shell.Lead(AreAttackersBlocked is null ? "Windows did not show its firewall." : string.Empty),
            Buttons = _shell.Buttons(state is null ? new PageButton(ButtonNames.BlockAttackers, _network.BlockAttackersAsync) : new PageButton(ButtonNames.UpdateDefender, _network.BlockAttackersAsync), state is null ? null : new PageButton(ButtonNames.StopBlocking, _network.StopBlockingAsync, ButtonRole.Second))
        };
    }

    private Page PublicLock()
    {
        if (!WasScanned) return Unknown(PageIcon.Permission, TabNames.PublicLock);
        List<Group> groups = [];
        if (Now.Current is { IsPublic: { } isPublic } here) groups.Add(new Group(string.Empty, [PageParts.Fact(here.NetworkName.Length > 0 ? here.NetworkName : "This network", isPublic ? "Public" : "Private")]));
        groups.Add(WhatItDoes("In a café, a hotel or an airport, no other device can reach this PC. Websites and apps work as before."));
        groups.Add(MayStop(Now.Current is { IsPublic: true, IsOwn: true }
            ? "Windows treats your own network as public too. There, sharing files and playing with others in the house stops, until you set it to private in Windows."
            : "Sharing files and playing with others in the same public network."));
        return new Page
        {
            Kind = PageKind.One, Groups = groups, Icon = IsPublicLocked == true ? PageIcon.Protected : PageIcon.Permission,
            Title = IsPublicLocked switch { true => "Locked in public networks", false => "Not locked in public networks", null => TabNames.PublicLock },
            Lead = _shell.Lead(IsPublicLocked is null ? "Windows did not show its firewall." : string.Empty),
            Buttons = _shell.Buttons(
                IsPublicLocked switch { false => new PageButton(ButtonNames.TurnOn, () => _network.LockPublicAsync(true)), true => new PageButton(ButtonNames.TurnOff, () => _network.LockPublicAsync(false), ButtonRole.Second), null => null },
                Now.Current is { IsPublic: true, IsOwn: true } ? new PageButton(ButtonNames.OpenInWindows, () => _shell.OpenWindows(WindowsPages.Network), ButtonRole.Second) : null)
        };
    }

    private Page Lookups()
    {
        if (!WasScanned) return Unknown(PageIcon.Web, TabNames.WebsiteLookups);
        List<Group> groups = [];
        var lookups = Now.Lookups;
        groups.AddGroup("Who finds websites for this PC", lookups?.Servers.Select((s, i) => new Row($"{i}", s.Owner.Length > 0 ? s.Owner : s.ServerAddress) { Value = s.IsEncrypted switch { true => "Encrypted", false => "Not encrypted", null => string.Empty }, Tone = s.IsEncrypted == true ? Tone.Good : Tone.Quiet }) ?? [], lookups is { HasChanged: true } ? Tone.Wait : Tone.Quiet, detail: lookups is { HasChanged: true } ? "New" : string.Empty);
        if (Now.Proxy is { } proxy)
        {
            List<Row> detour = [];
            if (proxy.ProxyAddress.Length > 0) detour.Add(PageParts.Fact("Through", proxy.ProxyAddress));
            if (proxy.ScriptAddress.Length > 0) detour.Add(new TextRow("script", $"Decided by {proxy.ScriptAddress}"));
            groups.AddGroup("Detour of web traffic", detour, proxy.HasChanged ? Tone.Wait : Tone.Quiet, detail: proxy.HasChanged ? "New" : string.Empty);
        }

        var isSafe = lookups is { IsSafe: true };
        if (!isSafe)
        {
            groups.Add(WhatItDoes("Quad9, a foundation in Switzerland, finds websites for this PC and refuses the ones that are known to be harmful. Nobody nearby can read along where Windows can encrypt it."));
            groups.Add(new Group("What you give up", [new TextRow("sees", "Quad9 then sees which websites you open. Until now, your router or internet provider does."), _shell.Web("more", "About Quad9", SafeLookups.HomePage)]));
            groups.Add(MayStop("Names that only a company network knows, and some sign-in pages of hotels."));
        }

        groups.AddTechnical(_shell, lookups?.Servers.Select((s, i) => new TextRow($"{i}", $"Server {s.ServerAddress}{(lookups.IsAutomatic ? ", given by the network" : ", set on this PC")}")) ?? []);
        var isNew = lookups is { HasChanged: true } || Now.Proxy is { HasChanged: true };
        return new Page
        {
            Kind = PageKind.One, Icon = isSafe ? PageIcon.Protected : PageIcon.Web, Groups = groups, Title = isSafe ? "Harmful websites are refused" : lookups is null ? TabNames.WebsiteLookups : "Safer website lookups are off",
            Lead = _shell.Lead(lookups is null ? "This PC is in no network, or Windows did not answer." : string.Empty),
            Buttons = _shell.Buttons(
                !isSafe && lookups is not null ? new PageButton(ButtonNames.TurnOn, () => _network.UseSafeLookupsAsync(true)) : null,
                lookups is { CanUndo: true } ? new PageButton(ButtonNames.Undo, () => _network.UseSafeLookupsAsync(false), ButtonRole.Second) : null,
                isNew ? new PageButton(ButtonNames.ThisIsFine, () => _network.Accept(null, NetworkNews.Lookups, NetworkNews.Proxy), ButtonRole.Second) : null,
                Now.Proxy is { IsOn: true } ? new PageButton(ButtonNames.OpenInWindows, () => _shell.OpenWindows(WindowsPages.Proxy), ButtonRole.Second) : null)
        };
    }
}
