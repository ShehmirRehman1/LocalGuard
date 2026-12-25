using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

// Network
public static partial class AppGuide
{
    private const string PutDoorBack = $"{ButtonNames.PutBack} under {ScreenNames.Apps} → {TabNames.Leftovers} brings it back.";

    private static GuideScreen NetworkScreen() => new(ScreenNames.Network, "network", "How safe the network is, who may reach this PC, and what gets blocked.",
    [
        new(TabNames.KnownAttackers, "attackers", "Blocks networks that belong to criminals, in both directions."),
        new(TabNames.PublicLock, "public", "Lets nobody in while the PC is in a café, a hotel or another network of strangers."),
        new(TabNames.WebsiteLookups, "lookups", "Who finds websites for this PC, a safer choice for it, and detours of web traffic."),
        new(TabNames.ThisWifi, "wifi", "How well the Wi-Fi is locked, and signs of a fake one."),
        new(TabNames.YourRouter, "router", "What the internet can reach in your network. Only in your own network."),
        new(TabNames.Devices, "devices", "Everything in your network, and what is new. Only in your own network."),
        new(TabNames.OnlineNow, "live", "Which program talks to where right now, with a button to cut it off."),
        new(TabNames.OpenDoors, "doors", "Programs that the firewall lets others reach."),
        new(TabNames.NetworkAccess, "programs", "Programs that wait for connections, and changed web addresses."),
        new(TabNames.SavedWifis, "saved", "Wi-Fis that this PC remembers.")
    ]);

    private static GuideEntry[] OfNetwork() =>
    [
        new("OwnNetwork", ScreenNames.Network, null, SettingNames.OwnNetwork, "Tells LocalGuard that this network is yours. Only then it asks the router what is open to the internet and looks which devices are there. Leave it off in cafés and at work.", GuideEffect.Changes, Undo: "Turn the switch off. LocalGuard then forgets the devices."),
        new("BlockAttackers", ScreenNames.Network, TabNames.KnownAttackers, ButtonNames.BlockAttackers, "Downloads the public DROP list of Spamhaus, networks that belong to criminals, and blocks them in Windows Firewall in both directions. It works while LocalGuard is closed.", GuideEffect.Changes, GuideAdmin.Yes, "Click Stop Blocking on the same page.") { Actions = [BrokerActionId.BlockBadNetworks] },
        new("UpdateAttackers", ScreenNames.Network, TabNames.KnownAttackers, ButtonNames.UpdateDefender, "Appears while known attackers are blocked. Downloads the newest list and blocks what is new on it.", GuideEffect.Changes, GuideAdmin.Yes, "Click Stop Blocking on the same page."),
        new("StopBlocking", ScreenNames.Network, TabNames.KnownAttackers, ButtonNames.StopBlocking, "Removes the firewall rules that block known attackers. Other rules stay.", GuideEffect.Changes, GuideAdmin.Yes, "Click Block Them on the same page.") { Actions = [BrokerActionId.UnblockBadNetworks] },
        new("LockPublic", ScreenNames.Network, TabNames.PublicLock, ButtonNames.TurnOn, "In public networks, no other device can reach this PC any more, whatever the firewall allows. Websites and apps work as before.", GuideEffect.Changes, GuideAdmin.Yes, "Click Turn Off on the same page.") { Actions = [BrokerActionId.LockPublicNetworks] },
        new("UnlockPublic", ScreenNames.Network, TabNames.PublicLock, ButtonNames.TurnOff, "Firewall permissions count in public networks again.", GuideEffect.Changes, GuideAdmin.Yes, "Click Turn On on the same page.") { Actions = [BrokerActionId.UnlockPublicNetworks] },
        new("SafeLookups", ScreenNames.Network, TabNames.WebsiteLookups, ButtonNames.TurnOn, "Quad9, a foundation in Switzerland, then finds websites for this PC and gives no address for those that are known to be harmful. Nobody on the way can read which ones you open, where Windows can encrypt it. Quad9 itself sees them.", GuideEffect.Changes, GuideAdmin.Yes, "Click Undo on the same page.") { Actions = [BrokerActionId.SafeLookupsOn] },
        new("UndoLookups", ScreenNames.Network, TabNames.WebsiteLookups, ButtonNames.Undo, "Puts back who found websites before LocalGuard changed it.", GuideEffect.Changes, GuideAdmin.Yes, "Click Turn On on the same page.") { Actions = [BrokerActionId.SafeLookupsOff] },
        new("CutOff", ScreenNames.Network, TabNames.OnlineNow, ButtonNames.CutOff, "On the page of a program. It can no longer send or receive anything over the network. The program itself stays.", GuideEffect.Changes, GuideAdmin.Yes, "Click Give Back on the same page.") { Actions = [BrokerActionId.CutOffProgram] },
        new("GiveBack", ScreenNames.Network, TabNames.OnlineNow, ButtonNames.GiveBack, "A program that was cut off can use the network again.", GuideEffect.Changes, GuideAdmin.Yes, "Cut it off again on its page.") { Actions = [BrokerActionId.GiveProgramInternet] },
        new("FindNames", ScreenNames.Network, TabNames.OnlineNow, ButtonNames.FindNames, "On the page of a program. Asks the lookup server of this PC for the names of the addresses it talks to."),
        new("CloseOldDoors", ScreenNames.Network, TabNames.OpenDoors, ButtonNames.CloseOldDoors, "Turns off the firewall rules of programs that are no longer on this PC.", GuideEffect.Changes, GuideAdmin.Yes, PutDoorBack),
        new("CloseDoor", ScreenNames.Network, TabNames.OpenDoors, ButtonNames.CloseDoor, "Others can no longer reach this program. The program still gets online itself.", GuideEffect.Changes, GuideAdmin.Yes, PutDoorBack) { Actions = [BrokerActionId.CloseFirewallDoor] },
        new("KnowIt", ScreenNames.Network, TabNames.Devices, ButtonNames.IKnowIt, "Beside a new device or a new firewall permission. It is no longer shown as new."),
        new("ThisIsFine", ScreenNames.Network, TabNames.ThisWifi, ButtonNames.ThisIsFine, "Appears when a Wi-Fi, the lookups or a detour are not the same as before. LocalGuard then takes the new state as the right one."),
        new("ForgetWifi", ScreenNames.Network, TabNames.SavedWifis, ButtonNames.ForgetWifi, "Windows forgets this Wi-Fi and no longer joins it by itself.", GuideEffect.Changes, Undo: "Join it again from the list of Wi-Fis in Windows. A Wi-Fi with a password asks for it."),
        new("ForgetOpenWifis", ScreenNames.Network, TabNames.SavedWifis, ButtonNames.ForgetOpenWifis, "Windows forgets every Wi-Fi without a password that it joins by itself.", GuideEffect.Changes, Undo: "Join them again from the list of Wi-Fis in Windows.")
    ];
}
