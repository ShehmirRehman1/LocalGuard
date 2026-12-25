using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>
/// Asks the router which doors to the internet are open (UPnP). It only talks to addresses of the own network, follows no
/// redirect, and only reads. A device is asked only at the address from which it answered itself.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class RouterFinder
{
    private const int MostDoors = 200, MostDevices = 40, DiscoveryPort = 1900;
    private static readonly IPAddress Everybody = new([239, 255, 255, 250]);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(3);

    public static async Task<(RouterInfo? Router, Dictionary<string, string> Names, string Problem)> AskAsync(NetworkLink link, CancellationToken ct)
    {
        using var http = RecordedHttp.CreateHomeClient(Patience, RouterAnswers.MostCharacters);
        var pages = await DiscoverAsync(link, ct).ConfigureAwait(false);
        var answers = await Task.WhenAll(pages.Take(MostDevices).Select(async p => (p.Address, p.Page, Text: await GetAsync(http, p.Page, ct).ConfigureAwait(false)))).ConfigureAwait(false);
        var names = answers.GroupBy(a => a.Address, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Select(a => RouterAnswers.ReadName(a.Text)).FirstOrDefault(n => n.Length > 0) ?? string.Empty, StringComparer.Ordinal);

        // A router can answer more than once. The answer that knows the doors counts
        var about = answers.Where(a => a.Address == link.RouterAddress).Select(a => RouterAnswers.ReadDescription(a.Text, a.Page)).OfType<RouterDescription>().OrderByDescending(d => d.Control is not null).FirstOrDefault();
        if (about is null) return (null, names, string.Empty);
        var router = new RouterInfo { DeviceName = about.DeviceName, Maker = about.Maker, Model = about.Model, OpensDoorsByItself = about.Control is not null };
        var problem = about.Control is null ? string.Empty : await ReadDoorsAsync(http, about, router.Doors, ct).ConfigureAwait(false);
        return (router, names, problem);
    }

    private static async Task<List<(string Address, Uri Page)>> DiscoverAsync(NetworkLink link, CancellationToken ct)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(link.OwnAddress, 0)); // otherwise Windows may ask a virtual adapter
        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, link.OwnAddress.GetAddressBytes());
        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1); // not beyond this network
        foreach (var kind in new[] { "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "upnp:rootdevice" })
        {
            var question = Encoding.ASCII.GetBytes($"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {kind}\r\n\r\n");
            await socket.SendToAsync(question, new IPEndPoint(Everybody, DiscoveryPort), ct).ConfigureAwait(false);
            if (link.Router is { } router) await socket.SendToAsync(question, new IPEndPoint(router, DiscoveryPort), ct).ConfigureAwait(false);
        }

        var found = new HashSet<(string, Uri)>();
        var buffer = new byte[8192];
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Patience);
        try
        {
            while (found.Count < 200)
            {
                var got = await socket.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), limit.Token).ConfigureAwait(false);
                var from = ((IPEndPoint)got.RemoteEndPoint).Address;
                if (PageOf(Encoding.ASCII.GetString(buffer, 0, got.ReceivedBytes), from) is { } page) found.Add((from.ToString(), page));
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Quiet: the time to answer is over
        }

        return [.. found];
    }

    /// <summary>The page a device names, only when it is on the device itself and in the own network.</summary>
    internal static Uri? PageOf(string answer, IPAddress from)
    {
        var line = answer.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith("location:", StringComparison.OrdinalIgnoreCase));
        return line is not null && Uri.TryCreate(line["location:".Length..].Trim(), UriKind.Absolute, out var page) && page.Scheme == Uri.UriSchemeHttp
            && IPAddress.TryParse(page.Host, out var host) && host.Equals(from) && HomeNetwork.IsLocal(from) ? page : null;
    }

    private static async Task<string> ReadDoorsAsync(HttpClient http, RouterDescription about, List<RouterDoor> doors, CancellationToken ct)
    {
        for (var i = 0; i < MostDoors; i++)
        {
            var body = $"""<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:GetGenericPortMappingEntry xmlns:u="{about.Service}"><NewPortMappingIndex>{i}</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>""";
            using var question = new HttpRequestMessage(HttpMethod.Post, about.Control) { Content = new StringContent(body, Encoding.UTF8, "text/xml") };
            question.Headers.TryAddWithoutValidation("SOAPAction", $"\"{about.Service}#GetGenericPortMappingEntry\"");
            try
            {
                using var answer = await http.SendAsync(question, ct).ConfigureAwait(false);
                var text = await answer.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                // Some routers end their list with an error of their own, so after the first door any error is the end
                if (answer.StatusCode == HttpStatusCode.InternalServerError && (i > 0 || RouterAnswers.IsEndOfDoors(text))) return string.Empty;
                if (!answer.IsSuccessStatusCode) return $"The router did not list what is open (answer {(int)answer.StatusCode}).";
                if (RouterAnswers.ReadDoor(text) is { } door) doors.Add(door);
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
            {
                RunContext.Log.Info("Network", $"The router stopped to answer: {ex.Message}");
                return "The router stopped answering before it had listed everything.";
            }
        }

        return $"The router has more than {MostDoors} openings. Only the first are listed.";
    }

    private static async Task<string> GetAsync(HttpClient http, Uri page, CancellationToken ct)
    {
        try
        {
            return await http.GetStringAsync(page, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            RunContext.Log.Info("Network", $"A device of the network named a page but did not show it: {ex.Message}");
            return string.Empty;
        }
    }
}
