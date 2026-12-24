using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>The connection that Windows uses for the internet now.</summary>
[SupportedOSPlatform("windows")]
internal sealed class NetworkLink
{
    /// <summary>Any address on the internet will do. Nothing is sent, Windows is only asked which way it would take.</summary>
    private static readonly uint SomewhereOutside = BitConverter.ToUInt32([192, 0, 2, 1]);
    private readonly NetworkInterface _adapter;

    private NetworkLink(NetworkInterface adapter, IPAddress own, IPAddress? router, int prefix)
    {
        (_adapter, OwnAddress, Router, Prefix) = (adapter, own, router, prefix);
        RouterHardware = router is null ? string.Empty : Neighbours.Resolve(router);
    }

    public string AdapterId => _adapter.Id;
    public int Index => _adapter.GetIPProperties().GetIPv4Properties().Index;
    public IPAddress OwnAddress { get; }
    public IPAddress? Router { get; }
    public string RouterAddress => Router?.ToString() ?? string.Empty;

    /// <summary>Empty when the router did not answer.</summary>
    public string RouterHardware { get; }
    public string OwnHardware => string.Join(':', _adapter.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));
    public bool IsBig => Prefix < 24;
    private int Prefix { get; }

    public IReadOnlyList<string> ReadLookupServers() =>
        Plain(_adapter.GetIPProperties().DnsAddresses.Where(a => !a.IsIPv6SiteLocal));

    /// <summary>A router has one address of each kind.</summary>
    public IReadOnlyList<string> ReadRouterAddresses() => Plain(_adapter.GetIPProperties().GatewayAddresses.Select(g => g.Address));

    /// <summary>The IPv6 networks this PC has an address in. Unlike at home with IPv4, these are addresses of the internet.</summary>
    public IReadOnlyList<IPNetwork> ReadNearby() =>
        [.. _adapter.GetIPProperties().UnicastAddresses.Where(a => a.Address is { AddressFamily: AddressFamily.InterNetworkV6, IsIPv6LinkLocal: false }).Select(a => new IPNetwork(new IPAddress([.. a.Address.GetAddressBytes().Take(8), .. new byte[8]]), 64)).Distinct()];

    // Windows adds the number of the network card to an IPv6 address
    private static List<string> Plain(IEnumerable<IPAddress> addresses) => [.. addresses.Select(a => new IPAddress(a.GetAddressBytes()).ToString()).Distinct(StringComparer.Ordinal)];

    public static NetworkLink? Find()
    {
        var isKnown = GetBestInterface(SomewhereOutside, out var index) == 0;
        var working = NetworkInterface.GetAllNetworkInterfaces().Where(a => a.OperationalStatus == OperationalStatus.Up && a.NetworkInterfaceType != NetworkInterfaceType.Loopback && a.Supports(NetworkInterfaceComponent.IPv4)).ToList();
        var adapter = isKnown ? working.Find(a => a.GetIPProperties().GetIPv4Properties()?.Index == index) : null;
        if (adapter?.GetIPProperties() is not { } about) return null;
        if (about.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork) is not { } own) return null;
        var router = about.GatewayAddresses.Select(g => g.Address).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
        return new NetworkLink(adapter, own.Address, router, own.PrefixLength);
    }

    public CurrentNetwork Describe()
    {
        var (name, isPublic) = AskWindows(AdapterId);
        return new CurrentNetwork
        {
            NetworkName = name.Length > 0 ? name : _adapter.Name, IsPublic = isPublic, IsWifi = _adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211, RouterAddress = RouterAddress,
            NetworkKey = RouterHardware.Length == 0 ? null : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(RouterHardware)))[..16]
        };
    }

    /// <summary>The other addresses of this network, at most 253 of them.</summary>
    public IEnumerable<IPAddress> OthersNearby()
    {
        var own = BitConverter.ToUInt32([.. OwnAddress.GetAddressBytes().Reverse()]);
        var size = 1u << (32 - Math.Clamp(Prefix, 24, 31));
        var first = own & ~(size - 1);
        for (var i = 1u; i < size - 1; i++)
        {
            if (first + i != own) yield return new IPAddress([.. BitConverter.GetBytes(first + i).Reverse()]);
        }
    }

    private static (string Name, bool? IsPublic) AskWindows(string adapterId)
    {
        object? manager = null;
        try
        {
            var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B")); // Network List Manager
            manager = type is null ? null : Activator.CreateInstance(type);
            if (manager is not INetworkListManager list || !Guid.TryParse(adapterId, out var wanted)) return (string.Empty, null);
            list.GetNetworkConnections(out var connections);
            while (connections.Next(1, out var connection, out var fetched) == 0 && fetched == 1)
            {
                connection.GetAdapterId(out var id);
                if (id != wanted) continue;
                connection.GetNetwork(out var network);
                network.GetName(out var name);
                network.GetCategory(out var category);
                return (name, category == 0); // 0 is public, 1 private, 2 a company
            }
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Network", "Windows did not say what kind of network this is", ex);
        }
        finally
        {
            if (manager is not null && Marshal.IsComObject(manager)) _ = Marshal.FinalReleaseComObject(manager);
        }

        return (string.Empty, null);
    }

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetBestInterface(uint destination, out int index);

    [ComImport]
    [Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetworkListManager
    {
        void GetNetworks(int kind, [MarshalAs(UnmanagedType.IUnknown)] out object networks);
        void GetNetwork(Guid id, out INetwork network);
        void GetNetworkConnections(out IEnumNetworkConnections connections);
    }

    [ComImport]
    [Guid("DCB00006-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IEnumNetworkConnections
    {
        [return: MarshalAs(UnmanagedType.IUnknown)]
        object NewEnum();

        [PreserveSig]
        int Next(uint count, out INetworkConnection connection, out uint fetched);
    }

    [ComImport]
    [Guid("DCB00005-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetworkConnection
    {
        void GetNetwork(out INetwork network);
        void IsConnectedToInternet([MarshalAs(UnmanagedType.VariantBool)] out bool isConnected);
        void IsConnected([MarshalAs(UnmanagedType.VariantBool)] out bool isConnected);
        void GetConnectivity(out int connectivity);
        void GetConnectionId(out Guid id);
        void GetAdapterId(out Guid id);
    }

    [ComImport]
    [Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetwork
    {
        void GetName([MarshalAs(UnmanagedType.BStr)] out string name);
        void SetName([MarshalAs(UnmanagedType.BStr)] string name);
        void GetDescription([MarshalAs(UnmanagedType.BStr)] out string description);
        void SetDescription([MarshalAs(UnmanagedType.BStr)] string description);
        void GetNetworkId(out Guid id);
        void GetDomainType(out int type);
        void GetNetworkConnections(out IEnumNetworkConnections connections);
        void GetTimeCreatedAndConnected(out uint createdLow, out uint createdHigh, out uint connectedLow, out uint connectedHigh);
        void IsConnectedToInternet([MarshalAs(UnmanagedType.VariantBool)] out bool isConnected);
        void IsConnected([MarshalAs(UnmanagedType.VariantBool)] out bool isConnected);
        void GetConnectivity(out int connectivity);
        void GetCategory(out int category);
    }
}
