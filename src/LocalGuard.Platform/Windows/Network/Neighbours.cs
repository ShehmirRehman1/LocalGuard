using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Which hardware is behind an address of the own network. Windows keeps this list anyway.</summary>
[SupportedOSPlatform("windows")]
internal static class Neighbours
{
    private const int LearnedByItself = 3;
    private const int RowSize = 24;
    private const int TooSmall = 122;

    /// <summary>Such as "00:11:22:33:44:55", or empty when there was no answer.</summary>
    public static string Resolve(IPAddress address)
    {
        var hardware = new byte[8];
        var length = hardware.Length;
        return SendARP(BitConverter.ToUInt32(address.GetAddressBytes()), 0, hardware, ref length) == 0 && length == 6 ? Text(hardware) : string.Empty;
    }

    /// <summary>One empty message to each address makes Windows look who is there. Nobody has to answer the message itself.</summary>
    public static void Knock(IPAddress from, IEnumerable<IPAddress> addresses)
    {
        const int discard = 9; // the port that throws everything away
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(from, 0));
        foreach (var address in addresses)
        {
            try
            {
                socket.SendTo([0], new IPEndPoint(address, discard));
            }
            catch (SocketException ex)
            {
                RunContext.Log.Info("Network", $"One address of the network could not be asked: {ex.SocketErrorCode}");
            }
        }
    }

    public static List<(IPAddress Address, string Hardware)> Read(int adapter)
    {
        var size = 0;
        if (GetIpNetTable(IntPtr.Zero, ref size, false) != TooSmall) return [];
        size += RowSize * 64; // more can arrive between the two questions
        var table = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(table, ref size, false) != 0) throw new InvalidOperationException("Windows did not show the devices of the network.");
            var found = new List<(IPAddress, string)>();
            for (var i = 0; i < Marshal.ReadInt32(table); i++)
            {
                var row = table + 4 + i * RowSize;
                if (Marshal.ReadInt32(row) != adapter || Marshal.ReadInt32(row, 4) != 6 || Marshal.ReadInt32(row, 20) != LearnedByItself) continue;
                var hardware = new byte[8];
                Marshal.Copy(row + 8, hardware, 0, 8);
                found.Add((new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 16))), Text(hardware)));
            }

            return found;
        }
        finally
        {
            Marshal.FreeHGlobal(table);
        }
    }

    private static string Text(byte[] hardware) => string.Join(':', hardware.Take(6).Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SendARP(uint destination, uint source, [Out] byte[] hardware, ref int length);

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetIpNetTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool isSorted);
}
