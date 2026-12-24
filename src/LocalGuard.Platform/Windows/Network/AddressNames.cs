using System.Net;
using System.Net.Sockets;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Asks the lookup server of this PC which name belongs to an address.</summary>
internal static class AddressNames
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(3);

    /// <summary>The name that belongs to an address, or empty.</summary>
    internal static async Task<string> FindAsync(IPAddress address, CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(address.ToString(), ct).WaitAsync(Patience, ct).ConfigureAwait(false);
            return IPAddress.TryParse(entry.HostName, out _) ? string.Empty : entry.HostName;
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException)
        {
            // Quiet: most addresses have no name, and the page says so
            return string.Empty;
        }
    }
}
