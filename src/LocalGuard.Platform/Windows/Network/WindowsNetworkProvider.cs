using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Reads the network from Windows. Only in the person's own network it also asks the router and the devices, never anything on the internet.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsNetworkProvider(ILocalGuardLogger logger) : INetworkProvider
{
    private const string NotOwn = "Only looked at in a network that you marked as yours.";

    public async Task<NetworkInfo> CollectAsync(Func<string, bool> isOwn, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(isOwn);
        var network = new NetworkInfo();
        var settings = new NetworkSettingsReader(new WindowsRegistryReader(logger));
        var link = Checks.Run<NetworkLink?>("network.connection", null, check =>
        {
            var found = NetworkLink.Find();
            if (found is null) check.NotApplicable("This PC is in no network.");
            return found;
        });
        if (link is not null)
        {
            network.Current = link.Describe();
            network.Current.IsOwn = network.Current.NetworkKey is { } key && isOwn(key);
        }

        // The router and the devices need some seconds, the rest is only reading
        var home = network.Current is { IsOwn: true } ? Task.Run(() => LookAtHomeAsync(network, link!, cancellationToken), cancellationToken) : Task.CompletedTask;
        if (network.Current is not { IsOwn: true })
        {
            Checks.Run("network.router", check => check.NotApplicable(NotOwn));
            Checks.Run("network.devices", check => check.NotApplicable(NotOwn));
        }

        ReadWifi(network);
        await Checks.RunAsync("network.lookups", async check =>
        {
            if (link is null)
            {
                check.NotApplicable("This PC is in no network.");
                return;
            }

            var servers = link.ReadLookupServers();
            network.Lookups = settings.ReadLookups(link.AdapterId, servers, link.ReadRouterAddresses(), link.ReadNearby(), await EncryptedLookups.ReadAsync(servers, cancellationToken).ConfigureAwait(false));
        }).ConfigureAwait(false);
        Checks.Run("network.proxy", _ => { network.Proxy = settings.ReadProxy(); });
        var rules = Checks.Run("network.doors", new Dictionary<string, string>(StringComparer.Ordinal), check =>
        {
            var all = settings.ReadFirewallRules();
            if (all.Count == 0)
            {
                check.CouldNotCheck("Windows did not show the rules of its firewall.");
                return all;
            }

            (network.Doors, var ofWindows) = FirewallDoors.Read(all, FirewallRules.IsGone);
            check.Found(network.Doors.Count);
            if (ofWindows > 0) check.Limit($"{Words.Count(ofWindows, "permission")} of Windows itself and of Store apps are counted but not listed.");
            return all;
        });
        Checks.Run("network.guard", check =>
        {
            network.Guard = new NetworkGuard { IsPublicLocked = settings.ReadPublicLock(), BadNetworks = GuardRules.ReadBadNetworks(rules), CutOff = GuardRules.ReadCutOff(rules, FirewallRules.IsGone) };
            if (rules.Count == 0) check.CouldNotCheck("Windows did not show the rules of its firewall.");
        });
        await home.ConfigureAwait(false);
        return network;
    }

    private static void ReadWifi(NetworkInfo network)
    {
        using var wifi = WifiApi.Open();
        Checks.Run("network.wifi", check =>
        {
            network.Wifi = wifi?.ReadCurrent();
            if (network.Current is { IsWifi: true } current && network.Wifi is null)
            {
                network.Wifi = new WifiConnection { NetworkName = current.NetworkName };
                check.CouldNotCheck("Windows shows this only while location access is on.");
            }
            else if (network.Wifi is null) check.NotApplicable("This PC does not use Wi-Fi now.");
            else if (network.Wifi.Lock is null) check.CouldNotCheck("LocalGuard does not know this kind of lock.");
        });
        Checks.Run("network.saved-wifi", check =>
        {
            if (wifi is null)
            {
                check.NotApplicable("This PC has no Wi-Fi.");
                return;
            }

            (network.SavedWifis, var unreadable) = wifi.ReadSaved();
            check.Found(network.SavedWifis.Count);
            if (unreadable > 0) check.Partly($"{Words.Count(unreadable, "saved Wi-Fi")} could not be read.");
        });
    }

    private static async Task LookAtHomeAsync(NetworkInfo network, NetworkLink link, CancellationToken ct)
    {
        var (router, names) = await Checks.RunAsync("network.router", ((RouterInfo?)null, new Dictionary<string, string>(StringComparer.Ordinal)), async check =>
        {
            var (found, known, problem) = await RouterFinder.AskAsync(link, ct).ConfigureAwait(false);
            if (problem.Length > 0) check.Partly(problem);
            if (found is not null) check.Found(found.Doors.Count);
            return (found, known);
        }).ConfigureAwait(false);
        network.Router = router;
        network.Devices = await Checks.RunAsync("network.devices", new List<NetworkDevice>(), async check =>
        {
            var devices = await DeviceFinder.FindAsync(link, names, ct).ConfigureAwait(false);
            check.Found(devices.Count);
            if (link.IsBig) check.Limit("The network is big. Only the 254 addresses around this PC were looked at.");
            return devices;
        }).ConfigureAwait(false);
    }
}
