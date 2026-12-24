using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Network;

/// <param name="Service">The exact name of the service that knows the doors.</param>
/// <param name="Control">Where to ask for the doors, always on the router itself. Null when it does not offer that.</param>
public sealed record RouterDescription(string DeviceName, string Maker, string Model, string Service, Uri? Control);

/// <summary>Reads what a router says about itself (UPnP). Its answers are not trusted: no outside addresses, no tricks in the XML.</summary>
public static class RouterAnswers
{
    public const int MostCharacters = 500_000;
    private const int LongestName = 80;

    /// <summary>Doors to remote control, file sharing, databases and cameras.</summary>
    private static readonly HashSet<int> RiskyPorts = [21, 22, 23, 135, 139, 445, 554, 1433, 3306, 3389, 5432, 5555, 5800, 5900, 5985, 5986, 6379, 8291, 9200, 27017];

    public static RouterDescription? ReadDescription(string xml, Uri from)
    {
        ArgumentNullException.ThrowIfNull(from);
        if (Parse(xml) is not { } page) return null;
        var service = page.Descendants().FirstOrDefault(e => e.Name.LocalName == "service" && Text(e, "serviceType") is var type && (type.StartsWith("urn:schemas-upnp-org:service:WANIPConnection:", StringComparison.Ordinal) || type.StartsWith("urn:schemas-upnp-org:service:WANPPPConnection:", StringComparison.Ordinal)));
        var control = service is not null && Uri.TryCreate(from, Text(service, "controlURL"), out var address) && address.Scheme == Uri.UriSchemeHttp && address.Host == from.Host ? address : null;
        return new RouterDescription(Plain(Text(page.Root!, "friendlyName")), Plain(Text(page.Root!, "manufacturer")), Plain($"{Text(page.Root!, "modelName")} {Text(page.Root!, "modelNumber")}"), service is null ? string.Empty : Plain(Text(service, "serviceType")), control);
    }

    /// <summary>One door, or null when the answer has none or it is closed.</summary>
    public static RouterDoor? ReadDoor(string xml)
    {
        if (Parse(xml)?.Root is not { } root || Text(root, "NewEnabled") is not ("1" or "true")) return null;
        if (!int.TryParse(Text(root, "NewExternalPort"), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || !int.TryParse(Text(root, "NewInternalPort"), NumberStyles.None, CultureInfo.InvariantCulture, out var inside)) return null;
        return new RouterDoor
        {
            Port = port, Protocol = Text(root, "NewProtocol").ToUpperInvariant() is "UDP" ? "UDP" : "TCP", TargetAddress = Plain(Text(root, "NewInternalClient")), TargetPort = inside,
            DoorName = Plain(Text(root, "NewPortMappingDescription")), IsRisky = RiskyPorts.Contains(port) || RiskyPorts.Contains(inside)
        };
    }

    /// <summary>Whether this answer says "there are no more doors", and not that something went wrong.</summary>
    public static bool IsEndOfDoors(string xml) => Parse(xml)?.Root is { } root && Text(root, "errorCode") is "713" or "714";

    /// <summary>The name a device gives itself in its description, or empty.</summary>
    public static string ReadName(string xml) => Parse(xml)?.Root is { } root ? Plain(Text(root, "friendlyName")) : string.Empty;

    private static XDocument? Parse(string xml)
    {
        if (xml.Length > MostCharacters) return null;
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            return XDocument.Load(reader);
        }
        catch (XmlException)
        {
            // Quiet: a device that answers nonsense counts as a device without an answer
            return null;
        }
    }

    private static string Text(XElement parent, string name) => parent.Descendants().FirstOrDefault(e => e.Name.LocalName == name)?.Value.Trim() ?? string.Empty;

    private static string Plain(string text)
    {
        var plain = string.Join(' ', new string([.. text.Select(c => char.IsControl(c) ? ' ' : c)]).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return plain.Length <= LongestName ? plain : plain[..LongestName];
    }
}
