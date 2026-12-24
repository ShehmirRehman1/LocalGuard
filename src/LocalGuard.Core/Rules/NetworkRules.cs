using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;

namespace LocalGuard.Core.Rules;

/// <summary>What is wrong with the network. Names of networks and devices stay out of these texts, because reports show them.</summary>
internal static class NetworkRules
{
    public static IEnumerable<DiagnosticFinding> Evaluate(NetworkInfo network, DateTimeOffset now) =>
        [.. OfWifi(network), .. OfSettings(network, now), .. OfDoors(network), .. OfHome(network)];

    private static IEnumerable<DiagnosticFinding> OfWifi(NetworkInfo network)
    {
        if (network.Wifi is { } wifi)
        {
            if (wifi.StrongerLockBefore is { } before)
            {
                yield return Found("network.wifi.weaker", FindingSeverity.High, "This Wi-Fi may be a fake", TabNames.ThisWifi,
                    $"It has the name of a Wi-Fi you used before, but a weaker lock. Before: {WifiLocks.Describe(before)}. Now: {WifiLocks.Describe(wifi.Lock)}. Attackers copy names so that people join.",
                    "Leave this Wi-Fi, unless you changed its settings yourself.");
            }
            else if (wifi.Lock == WifiLock.None)
            {
                yield return Found("network.wifi.no-lock", FindingSeverity.Medium, "This Wi-Fi has no password", TabNames.ThisWifi, "People nearby can see which websites and services you use.", "Use another Wi-Fi or your phone's connection for anything private.");
            }
            else if (wifi.Lock is WifiLock.Wep or WifiLock.Wpa)
            {
                yield return Found("network.wifi.old-lock", FindingSeverity.Medium, "This Wi-Fi has an old lock", TabNames.ThisWifi, $"Its lock can be broken by people nearby: {WifiLocks.Describe(wifi.Lock)}.", "Choose WPA3 or WPA2 with AES in the settings of the router.");
            }

            if (wifi.HasOtherRouter) yield return Found("network.wifi.other-router", FindingSeverity.Medium, "This Wi-Fi has another router than before", TabNames.ThisWifi, "The name is the same, but the router is not. That is normal after buying a new one, and in companies. It is also how a fake Wi-Fi looks.", "If the router did not change, leave this Wi-Fi.");
            if (wifi.HasOpenTwin == true) yield return Found("network.wifi.twin", FindingSeverity.Medium, "A Wi-Fi nearby copies this name", TabNames.ThisWifi, "It has the same name, but no password. Attackers do this so that devices join them by mistake.", "Before you join, check that the Wi-Fi asks for its password.");
        }

        var open = network.SavedWifis.Count(w => w is { Lock: WifiLock.None, JoinsByItself: true });
        if (open > 0) yield return Found("network.saved-wifi.open", FindingSeverity.Medium, $"This PC joins {Words.Count(open, "Wi-Fi")} without a password by itself", TabNames.SavedWifis, "Anybody can set up a Wi-Fi with the same name, and this PC would join it.", "Forget the ones you do not need. You can join them again at any time.");
    }

    private static IEnumerable<DiagnosticFinding> OfSettings(NetworkInfo network, DateTimeOffset now)
    {
        if (network.Lookups is { HasChanged: true } lookups)
        {
            yield return Found("network.lookups.changed", FindingSeverity.Medium, "Website addresses come from somewhere else now", TabNames.WebsiteLookups,
                $"The server that finds websites for this PC is not the same as last time in this network. Now: {string.Join(", ", lookups.Servers.Select(s => s.Owner.Length > 0 ? s.Owner : "an unknown server").Distinct(StringComparer.Ordinal))}. Harmful programs change this to show fake websites.",
                "If you did not change this, scan for malware and check your router.");
        }

        if (network.Proxy is { HasChanged: true, IsOn: true }) yield return Found("network.proxy.changed", FindingSeverity.Medium, "Your web traffic takes a new detour", TabNames.WebsiteLookups, "A proxy is set that was not there before. Everything you do on the web can pass through it. Companies do this, and harmful programs too.", "If nobody told you about it, turn it off in Windows.");
        if (network.Guard.BadNetworks?.IsOld(now) == true) yield return Found("network.guard.old-list", FindingSeverity.Medium, "The list of known attackers is old", TabNames.KnownAttackers, "New networks of attackers appear all the time. The ones on the old list stay blocked.", "Download the newest list.");
    }

    private static IEnumerable<DiagnosticFinding> OfDoors(NetworkInfo network)
    {
        var gone = network.Doors.FindAll(d => d.IsGone);
        if (gone.Count > 0) yield return Found("network.doors.gone", FindingSeverity.Medium, Words.Count(gone.Count, "door is open for a program that is gone", "doors are open for programs that are gone"), TabNames.OpenDoors, "The firewall still lets others reach these programs. Another program could take their place and use the open door.", "Close them. The programs are gone, so nothing stops working.", Names(gone));
        var added = network.Doors.FindAll(d => d.IsNew);
        if (added.Count > 0) yield return Found("network.doors.new", FindingSeverity.Medium, Words.Count(added.Count, "new door in the firewall", "new doors in the firewall"), TabNames.OpenDoors, "Since the last look, others in the network may reach more programs.", "Close the ones you do not know.", Names(added));

        static string Names(List<FirewallDoor> doors) => string.Join(Environment.NewLine, doors.Select(d => $"{d.Name}: {string.Join("; ", d.Openings)} {d.Program}".Trim()));
    }

    private static IEnumerable<DiagnosticFinding> OfHome(NetworkInfo network)
    {
        var risky = network.Router?.Doors.FindAll(d => d.IsRisky) ?? [];
        if (risky.Count > 0) yield return Found("network.router.risky", FindingSeverity.High, "Your router lets the internet in", TabNames.YourRouter, $"{Words.Count(risky.Count, "door")} of a kind that attackers look for {(risky.Count == 1 ? "leads" : "lead")} from the internet to a device in your network.", "Close it in the settings of the router, unless you opened it on purpose.", string.Join(Environment.NewLine, risky.Select(d => $"{d.Protocol} port {d.Port}")));
        var devices = network.Devices.FindAll(d => d.IsNew);
        if (devices.Count > 0) yield return Found("network.devices.new", FindingSeverity.Medium, Words.Count(devices.Count, "new device in your network", "new devices in your network"), TabNames.Devices, $"{(devices.Count == 1 ? "It was" : "They were")} not there before. A phone can come back as a new device, because it changes its address.", $"If {(devices.Count == 1 ? "it is" : "one is")} not yours, change the password of your Wi-Fi.", string.Join(Environment.NewLine, devices.Select(d => d.Maker.Length > 0 ? d.Maker : "Unknown maker")));
    }

    private static DiagnosticFinding Found(string id, FindingSeverity severity, string title, string tab, string summary, string advice, string details = "") => new()
    {
        RuleId = id, Category = ScreenNames.Network, Severity = severity, Title = title, PlainSummary = summary, TechnicalDetails = details,
        Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Network, tab)}. {advice}", Safety = SafetyClassification.ReadOnly
    };
}
