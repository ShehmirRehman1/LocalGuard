using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace LocalGuard.Core.Network;

/// <summary>
/// Before a website opens, the PC asks a server for its address. Quad9, a foundation in Switzerland, gives no address for websites
/// that are known to be harmful.
/// </summary>
[SuppressMessage("Security", "S1313:Do not hardcode IP addresses", Justification = "The public addresses of lookup services never change. They are their names.")]
public static class SafeLookups
{
    public const string Name = "Quad9", OwnRouter = "Your router", NearbyDevice = "A device in your network";
    public const string HomePage = "https://quad9.net/";
    public const string EncryptedAddress = "https://dns.quad9.net/dns-query";

    /// <summary>Where the helper keeps the servers from before. Only administrators can write there.</summary>
    public const string UndoKeyPath = @"SOFTWARE\LocalGuard\Dns";

    public static IReadOnlyList<string> V4 { get; } = ["9.9.9.9", "149.112.112.112"];
    public static IReadOnlyList<string> V6 { get; } = ["2620:fe::fe", "2620:fe::9"];

    private static readonly (string Owner, string[] Networks)[] Known =
    [
        (Name, ["9.9.9.0/24", "149.112.112.0/24", "2620:fe::/48"]),
        ("Cloudflare", ["1.1.1.0/24", "1.0.0.0/24", "2606:4700:4700::/48"]),
        ("Google", ["8.8.8.0/24", "8.8.4.0/24", "2001:4860:4860::/48"]),
        ("OpenDNS", ["208.67.220.0/23", "2620:119::/32"]),
        ("AdGuard", ["94.140.14.0/23", "2a10:50c0::/32"])
    ];

    public static bool IsSafe(string server) => V4.Concat(V6).Any(s => IPAddress.TryParse(server, out var its) && its.Equals(IPAddress.Parse(s)));

    /// <summary>Empty when nobody can say.</summary>
    /// <param name="nearby">The networks this PC has an address in. With IPv6 these are addresses of the internet.</param>
    public static string OwnerOf(string server, IReadOnlyCollection<string> routers, IReadOnlyCollection<IPNetwork>? nearby = null)
    {
        if (!IPAddress.TryParse(server, out var address)) return string.Empty;
        ArgumentNullException.ThrowIfNull(routers);
        if (routers.Any(r => IPAddress.TryParse(r, out var router) && address.Equals(router))) return OwnRouter;
        if (Array.Find(Known, k => Array.Exists(k.Networks, n => IPNetwork.Parse(n).Contains(address))).Owner is { } owner) return owner;
        return IPAddress.IsLoopback(address) ? "A program on this PC" : HomeNetwork.IsLocal(address) || nearby?.Any(n => n.Contains(address)) == true ? NearbyDevice : string.Empty;
    }
}

/// <summary>Which addresses belong to a home or office network.</summary>
public static class HomeNetwork
{
    private static readonly IPNetwork[] Local = [.. new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7" }.Select(n => IPNetwork.Parse(n))];

    public static bool IsLocal(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var plain = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return Array.Exists(Local, n => n.Contains(plain));
    }
}
