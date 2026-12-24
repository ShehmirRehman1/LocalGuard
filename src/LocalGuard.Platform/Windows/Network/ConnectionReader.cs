using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Network;

namespace LocalGuard.Platform.Windows.Network;

/// <param name="IsLocal">It is in the own network, not on the internet.</param>
public sealed record Talk(string Address, int Port, bool IsLocal);

/// <summary>A program that is connected to something right now.</summary>
/// <param name="Program">Its file. Empty when Windows does not say, such as for its own services.</param>
public sealed record ProgramTraffic(string Name, string Program, IReadOnlyList<Talk> Talks);

/// <summary>Who is connected to what at this moment, as Windows tells every program. It sees that there is a connection, never what is in it.</summary>
public static class ConnectionReader
{
    private const int EstablishedOnly = 4; // TCP_TABLE_OWNER_PID_CONNECTIONS
    private const int Established = 5;
    private const int TooSmall = 122;
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<ProgramTraffic> Read()
    {
        if (!OperatingSystem.IsWindows()) return [];
        var all = Rows(AddressFamily.InterNetwork, 24, r => (State: Marshal.ReadInt32(r), Address: new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(r, 12))), Port: PortOf(r, 16), Process: Marshal.ReadInt32(r, 20)))
            .Concat(Rows(AddressFamily.InterNetworkV6, 56, r => (State: Marshal.ReadInt32(r, 48), Address: V6(r + 24), Port: PortOf(r, 44), Process: Marshal.ReadInt32(r, 52))));
        return
        [
            .. all.Where(c => c.State == Established && c.Process > 0 && !IPAddress.IsLoopback(c.Address))
                .Select(c => (Program: ProgramOf(c.Process), c.Address, c.Port))
                .GroupBy(c => c.Program)
                .Select(g => new ProgramTraffic(g.Key.Name, g.Key.File, [.. g.Select(c => new Talk(c.Address.ToString(), c.Port, HomeNetwork.IsLocal(c.Address))).Distinct().OrderBy(t => t.IsLocal).ThenBy(t => t.Address, StringComparer.Ordinal).ThenBy(t => t.Port)]))
                .OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase)
        ];
    }

    /// <summary>Asks the lookup server of this PC for the names of addresses. Those without a name are left out.</summary>
    public static async Task<IReadOnlyDictionary<string, string>> FindNamesAsync(IEnumerable<string> addresses, CancellationToken ct)
    {
        var found = await Task.WhenAll(addresses.Distinct(StringComparer.Ordinal).Take(60).Select(async a => (Address: a, Name: await AddressNames.FindAsync(IPAddress.Parse(a), ct).ConfigureAwait(false)))).ConfigureAwait(false);
        return found.Where(f => f.Name.Length > 0).ToDictionary(f => f.Address, f => f.Name, StringComparer.Ordinal);
    }

    private static (string Name, string File) ProgramOf(int process)
    {
        var file = ProgramOfProcess.Find(process) ?? string.Empty;
        if (file.Length > 0) return (NameOf(file), file);
        try
        {
            using var running = Process.GetProcessById(process);
            return (running.ProcessName, string.Empty);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            // Quiet: it ended meanwhile
            return ("A program that just ended", string.Empty);
        }
    }

    /// <summary>What the maker calls the program, such as "Google Chrome" and not "chrome".</summary>
    private static string NameOf(string file)
    {
        lock (Names)
        {
            if (Names.TryGetValue(file, out var known)) return known;
        }

        var name = Path.GetFileNameWithoutExtension(file);
        try
        {
            if (FileVersionInfo.GetVersionInfo(file).FileDescription is { Length: > 1 and < 60 } told) name = told.Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Info("Network", $"A program could not be asked for its name: {ex.Message}");
        }

        lock (Names) Names[file] = name;
        return name;
    }

    private static List<T> Rows<T>(AddressFamily family, int rowSize, Func<IntPtr, T> read)
    {
        const int isUnknown = 50; // no IPv6 on this PC
        var size = 0;
        var code = GetExtendedTcpTable(IntPtr.Zero, ref size, false, (int)family, EstablishedOnly, 0);
        // Connections come and go between two questions, so the first answer can already be too small
        for (var tries = 0; code == TooSmall && tries < 5; tries++)
        {
            size += rowSize * 64;
            var table = Marshal.AllocHGlobal(size);
            try
            {
                code = GetExtendedTcpTable(table, ref size, false, (int)family, EstablishedOnly, 0);
                if (code == 0) return [.. Enumerable.Range(0, Marshal.ReadInt32(table)).Select(i => read(table + 4 + i * rowSize))];
            }
            finally
            {
                Marshal.FreeHGlobal(table);
            }
        }

        return code is 0 or isUnknown ? [] : throw new InvalidOperationException($"Windows did not show the connections (code {code}).");
    }

    private static int PortOf(IntPtr row, int place) => (Marshal.ReadByte(row, place) << 8) | Marshal.ReadByte(row, place + 1);

    private static IPAddress V6(IntPtr place)
    {
        var bytes = new byte[16];
        Marshal.Copy(place, bytes, 0, 16);
        var address = new IPAddress(bytes);
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetExtendedTcpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool isSorted, int family, int kind, uint reserved);
}
