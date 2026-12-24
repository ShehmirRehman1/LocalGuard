using System.Net;
using System.Runtime.Versioning;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Finds the devices of the own network.</summary>
[SupportedOSPlatform("windows")]
internal static class DeviceFinder
{
    private static readonly TimeSpan TimeToAnswer = TimeSpan.FromSeconds(4);

    /// <param name="names">Names that devices told the router search, by address.</param>
    public static async Task<List<NetworkDevice>> FindAsync(NetworkLink link, IReadOnlyDictionary<string, string> names, CancellationToken ct)
    {
        Neighbours.Knock(link.OwnAddress, link.OthersNearby());
        await Task.Delay(TimeToAnswer, ct).ConfigureAwait(false);
        var others = Neighbours.Read(link.Index).Where(n => HomeNetwork.IsLocal(n.Address)).DistinctBy(n => n.Hardware, StringComparer.Ordinal).ToList();

        // Only a server in the own network knows these names, and nobody outside is asked for them
        var servers = link.ReadLookupServers();
        var isLocalServer = servers.Count > 0 && servers.All(s => IPAddress.TryParse(s, out var address) && HomeNetwork.IsLocal(address));
        var devices = await Task.WhenAll(others.Select(async n =>
        {
            var address = n.Address.ToString();
            var name = names.GetValueOrDefault(address) is { Length: > 0 } told ? told : isLocalServer ? await AddressNames.FindAsync(n.Address, ct).ConfigureAwait(false) : string.Empty;
            return new NetworkDevice { DeviceName = name, IpAddress = address, HardwareAddress = n.Hardware, Maker = HardwareMakers.Find(n.Hardware), HidesItsMaker = HardwareMakers.IsMadeUp(n.Hardware), IsRouter = address == link.RouterAddress };
        })).ConfigureAwait(false);
        var own = new NetworkDevice { DeviceName = Environment.MachineName, IpAddress = link.OwnAddress.ToString(), HardwareAddress = link.OwnHardware, Maker = HardwareMakers.Find(link.OwnHardware), HidesItsMaker = HardwareMakers.IsMadeUp(link.OwnHardware), IsThisPc = true };
        return [.. devices.Append(own).OrderByDescending(d => d.IsRouter).ThenByDescending(d => d.IsThisPc).ThenBy(d => d.DeviceName.Length == 0).ThenBy(d => d.DeviceName, StringComparer.CurrentCultureIgnoreCase).ThenBy(d => d.Maker, StringComparer.CurrentCultureIgnoreCase)];
    }
}
