using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.Pages;

// The network this PC is in: its Wi-Fi, its router and its devices
public sealed partial class NetworkPages
{
    private Page ThisWifi()
    {
        if (!WasScanned) return Unknown(PageIcon.Network, TabNames.ThisWifi);
        if (Now.Wifi is not { } wifi) return new Page { Kind = PageKind.One, Icon = PageIcon.Network, Title = "No Wi-Fi is in use" };
        List<Group> groups = [];
        List<Row> odd = [];
        if (wifi.StrongerLockBefore is { } before) odd.Add(new TextRow("weaker", $"Its lock is weaker than before. Before: {WifiLocks.Describe(before)}. Leave it, unless you changed it yourself."));
        if (wifi.HasOtherRouter) odd.Add(new TextRow("other", "It has the same name as before, but another router. That is normal after buying a new one."));
        if (wifi.HasOpenTwin == true) odd.Add(new TextRow("twin", "One nearby has the same name and no password. Join only the one that asks for it."));
        groups.AddGroup("May be a fake", odd, Tone.Wait);
        var isWeak = wifi.Lock is WifiLock.None or WifiLock.Wep or WifiLock.Wpa;
        groups.Add(new Group(string.Empty,
        [
            PageParts.Fact("Lock", WifiLocks.Describe(wifi.Lock), wifi.Lock is null ? Tone.Quiet : isWeak ? Tone.Wait : Tone.Good),
            PageParts.Fact("Signal", wifi.SignalPercent is { } signal ? $"{signal}%" : NotKnown),
            PageParts.Fact("Copy of it nearby", wifi.HasOpenTwin switch { true => "Yes", false => "None", null => NotKnown }, wifi.HasOpenTwin == true ? Tone.Wait : Tone.Quiet)
        ]));
        var isChanged = wifi.StrongerLockBefore is not null || wifi.HasOtherRouter;
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Network, Title = wifi.NetworkName.Length > 0 ? wifi.NetworkName : TabNames.ThisWifi, Groups = groups,
            Lead = _shell.Lead(wifi.Lock is null ? "Windows shows its lock only while location access is on." : wifi.Lock == WifiLock.None ? "People nearby can see which websites you use." : string.Empty),
            Buttons = _shell.Buttons(
                wifi.Lock is null ? new PageButton(ButtonNames.OpenInWindows, () => _shell.OpenWindows(WindowsPages.Location)) : null,
                isChanged ? new PageButton(ButtonNames.ThisIsFine, () => _network.Accept(null, NetworkNews.Wifi), ButtonRole.Second) : null)
        };
    }

    /// <summary>In a café or at work, asking around in the network is not for LocalGuard to decide.</summary>
    private Page OnlyInYourOwn(PageIcon icon, string title, string what) => new()
    {
        Kind = PageKind.One, Icon = icon, Title = title, Lead = _shell.Lead(Now.Current is null ? "Not connected." : string.Empty),
        Groups = Now.Current is null ? [] : [Now.Current.NetworkKey is null ? new Group(string.Empty, [new TextRow("vpn", "This connection has no router that could be asked, as with a VPN.")]) : new Group(string.Empty, [OwnSwitch(), new TextRow("why", what)])]
    };

    private Page Router()
    {
        if (!WasScanned) return Unknown(PageIcon.Router, TabNames.YourRouter);
        if (Now.Current is not { IsOwn: true } here) return OnlyInYourOwn(PageIcon.Router, TabNames.YourRouter, "LocalGuard then asks the router which doors to the internet are open. Leave it off in networks of others.");
        if (Now.Router is not { } router) return new Page { Kind = PageKind.One, Icon = PageIcon.Router, Title = TabNames.YourRouter, Lead = _shell.Lead("It did not answer, so its doors are not known."), Groups = [new Group(string.Empty, [PageParts.Fact("Address", here.RouterAddress), OwnSwitch()])] };

        List<Group> groups = [];
        groups.AddGroup("Attackers look for these", router.Doors.Where(d => d.IsRisky).Select(DoorRow), Tone.Bad);
        groups.AddGroup("Open to the internet", router.Doors.Where(d => !d.IsRisky).Select(DoorRow), most: 6);
        if (router.Doors.Count == 0) groups.Add(new Group("Open to the internet", [new TextRow("none", router.OpensDoorsByItself ? "No device has opened a door." : "The router does not say. Programs cannot open doors by themselves, which is the safer setting.")]));
        groups.Add(new Group(string.Empty,
        [
            PageParts.Fact("Made by", router.Maker.Length > 0 ? router.Maker : NotKnown), PageParts.Fact("Model", router.Model.Length > 0 ? router.Model : NotKnown), PageParts.Fact("Address", here.RouterAddress),
            PageParts.Fact("Programs can open doors", router.OpensDoorsByItself ? "Yes" : "No"), OwnSwitch()
        ]));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Router, Title = router.DeviceName.Length > 0 ? router.DeviceName : TabNames.YourRouter, Groups = groups, Lead = _shell.Lead(string.Empty) };

        Row DoorRow(RouterDoor door, int index) => new($"{index}", door.DoorName.Length > 0 ? door.DoorName : WayOf(door.Port)) { Value = $"{door.Protocol} port {door.Port}, to {TargetOf(door)}{(door.TargetPort is > 0 and var inside && inside != door.Port ? $" port {inside}" : string.Empty)}", Tone = door.IsRisky ? Tone.Bad : Tone.Quiet };
        string TargetOf(RouterDoor door) => Now.Devices.Find(d => d.IpAddress == door.TargetAddress) is { } device ? device.IsThisPc ? "this PC" : NameOf(device) : door.TargetAddress;
    }

    private static string NameOf(NetworkDevice device) =>
        device.IsThisPc ? "This PC" : device.DeviceName.Length > 0 ? device.DeviceName : device.IsRouter ? "Router" : device.Maker.Length > 0 ? device.Maker : "Unnamed device";

    private Page Devices()
    {
        if (!WasScanned) return Unknown(PageIcon.Devices, TabNames.Devices);
        if (Now.Current is not { IsOwn: true }) return OnlyInYourOwn(PageIcon.Devices, TabNames.Devices, "LocalGuard then looks which devices are in your network and tells you when a new one appears. Leave it off in networks of others.");
        var all = Now.Devices.Index().ToList();
        List<Group> groups = [];
        groups.AddGroup("New", all.Where(d => d.Item.IsNew).Select(d => DeviceRow(d, isNew: true)), Tone.Wait, most: 6);
        groups.AddGroup("Known", all.Where(d => !d.Item.IsNew).Select(d => DeviceRow(d, isNew: false)), most: 10);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [PageParts.Empty(_network.Scan, "Network.Devices", "No other device answered.")]));
        return new Page { Kind = PageKind.Hub, Title = all.Count > 0 ? Words.Count(all.Count, "device") : TabNames.Devices, Lead = _shell.Lead(all.Count > 0 ? "Devices that sleep are missing." : string.Empty), Groups = groups };
    }

    private Row DeviceRow((int Index, NetworkDevice Item) device, bool isNew)
    {
        var name = NameOf(device.Item);
        return new Row($"{device.Index}", name)
        {
            Icon = device.Item.IsRouter ? PageIcon.Router : device.Item.IsThisPc ? PageIcon.Computer : PageIcon.Devices, Path = $"{Device}{device.Index}", Value = device.Item.HidesItsMaker && !device.Item.IsThisPc ? "Maker hidden" : device.Item.Maker.Length > 0 && device.Item.Maker != name ? device.Item.Maker : device.Item.IpAddress,
            Button = isNew ? _shell.RowButton(ButtonNames.IKnowIt, () => Known(device.Item)) : null
        };
    }

    private Task Known(NetworkDevice device)
    {
        _network.Accept(device.HardwareAddress, NetworkNews.Devices);
        return Task.CompletedTask;
    }

    private Page DevicePage(NetworkDevice device)
    {
        List<Group> groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Made by", device.Maker.Length > 0 ? device.Maker : device.HidesItsMaker ? "Hidden by the device" : NotKnown), PageParts.Fact("Address", device.IpAddress),
                PageParts.Fact("First seen", device.FirstSeenUtc is { } seen ? PageParts.Ago(seen) : NotKnown)
            ])
        ];
        if (device.IsNew) groups.Add(new Group("Not yours?", [new TextRow("not", "Change the password of your Wi-Fi in the settings of the router. Every device then has to sign in again.")]));
        groups.AddTechnical(_shell, [new TextRow("hardware", $"Hardware address {device.HardwareAddress}")]);
        return new Page
        {
            Kind = PageKind.One, Icon = device.IsRouter ? PageIcon.Router : device.IsThisPc ? PageIcon.Computer : PageIcon.Devices, Title = NameOf(device), Groups = groups,
            Lead = _shell.Lead(device.HidesItsMaker && device.IsNew ? "Phones hide who made them, also your own." : string.Empty),
            Buttons = _shell.Buttons(device.IsNew ? new PageButton(ButtonNames.IKnowIt, () => Known(device)) : null)
        };
    }
}
