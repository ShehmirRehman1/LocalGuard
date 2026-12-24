using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Network;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>Asks the Wi-Fi service of Windows. It never asks for passwords.</summary>
[SupportedOSPlatform("windows")]
public sealed class WifiApi : IDisposable
{
    private const int Version = 2, CurrentConnection = 7, Connected = 1;
    private const int ListHeader = 8, AdapterSize = 532, ProfileSize = 516, NearbySize = 628;
    private const int NameChars = 256;

    // Places inside the answers of Windows (WLAN_CONNECTION_ATTRIBUTES and WLAN_AVAILABLE_NETWORK)
    private const int LinkName = 520, LinkSignal = 576, LinkSignIn = 596, LinkCipher = 600;
    private const int NearbyName = 512, NearbyIsSecured = 608, NearbySignIn = 612, NearbyCipher = 616;

    private readonly IntPtr _session;
    private readonly List<(Guid Id, int State)> _adapters;

    private WifiApi(IntPtr session, List<(Guid, int)> adapters) => (_session, _adapters) = (session, adapters);

    /// <summary>Null when this PC has no Wi-Fi.</summary>
    public static WifiApi? Open()
    {
        try
        {
            if (WlanOpenHandle(Version, IntPtr.Zero, out _, out var session) != 0) return null;
            var adapters = WlanEnumInterfaces(session, IntPtr.Zero, out var list) == 0 ? ReadList(list, AdapterSize, row => (ReadGuid(row), Marshal.ReadInt32(row, 16 + NameChars * 2))) : [];
            if (adapters.Count > 0) return new WifiApi(session, adapters);
            _ = WlanCloseHandle(session, IntPtr.Zero);
        }
        catch (DllNotFoundException)
        {
            // Quiet: Windows Server without the Wi-Fi feature. Then there is no Wi-Fi either
        }

        return null;
    }

    /// <summary>Null when there is no Wi-Fi connection, or when Windows keeps it secret because location access is off.</summary>
    public WifiConnection? ReadCurrent()
    {
        foreach (var (adapter, _) in _adapters.Where(a => a.State == Connected))
        {
            var id = adapter;
            if (WlanQueryInterface(_session, ref id, CurrentConnection, IntPtr.Zero, out _, out var answer, IntPtr.Zero) != 0) continue;
            try
            {
                var kind = WifiLocks.From(Marshal.ReadInt32(answer, LinkSignIn), Marshal.ReadInt32(answer, LinkCipher));
                var name = ReadName(answer + LinkName);
                return new WifiConnection { NetworkName = name, Lock = kind, SignalPercent = Marshal.ReadInt32(answer, LinkSignal), HasOpenTwin = HasOpenTwin(adapter, name, kind) };
            }
            finally
            {
                WlanFreeMemory(answer);
            }
        }

        return null;
    }

    /// <returns>The saved Wi-Fis, and how many could not be read.</returns>
    public (List<SavedWifi> Saved, int Unreadable) ReadSaved()
    {
        var saved = new Dictionary<string, SavedWifi>(StringComparer.Ordinal);
        var unreadable = 0;
        foreach (var (adapter, _) in _adapters)
        {
            foreach (var name in ProfilesOf(adapter))
            {
                var id = adapter;
                uint flags = 0;
                if (WlanGetProfile(_session, ref id, name, IntPtr.Zero, out var xml, ref flags, IntPtr.Zero) != 0)
                {
                    unreadable++;
                    continue;
                }

                var profile = WifiLocks.ReadProfile(name, Marshal.PtrToStringUni(xml) ?? string.Empty);
                WlanFreeMemory(xml);
                if (profile is null) unreadable++;
                else saved[name] = profile;
            }
        }

        return ([.. saved.Values.OrderBy(w => w.NetworkName, StringComparer.CurrentCultureIgnoreCase)], unreadable);
    }

    /// <summary>Makes Windows forget a Wi-Fi. Says why when that did not work.</summary>
    public string? Forget(string name)
    {
        var problem = "It is no longer saved.";
        foreach (var (adapter, _) in _adapters.Where(a => ProfilesOf(a.Id).Contains(name, StringComparer.Ordinal)))
        {
            var id = adapter;
            var code = WlanDeleteProfile(_session, ref id, name, IntPtr.Zero);
            if (code != 0) return code == 5 ? "Windows allows this only to an administrator. Forget it under Wi-Fi in the settings of Windows." : new System.ComponentModel.Win32Exception(code).Message;
            problem = string.Empty;
        }

        return problem.Length > 0 ? problem : null;
    }

    public void Dispose() => _ = WlanCloseHandle(_session, IntPtr.Zero);

    private List<string> ProfilesOf(Guid adapter) =>
        WlanGetProfileList(_session, ref adapter, IntPtr.Zero, out var list) == 0 ? ReadList(list, ProfileSize, row => Marshal.PtrToStringUni(row) ?? string.Empty) : [];

    // Only what Windows saw anyway. This starts no search of its own
    private bool? HasOpenTwin(Guid adapter, string name, WifiLock? own)
    {
        var code = WlanGetAvailableNetworkList(_session, ref adapter, 0, IntPtr.Zero, out var list);
        if (code != 0)
        {
            RunContext.Log.Info("Network", $"Windows did not list the Wi-Fis nearby (code {code}).");
            return null;
        }

        var nearby = ReadList(list, NearbySize, row => (Name: ReadName(row + NearbyName), IsSecured: Marshal.ReadInt32(row, NearbyIsSecured) != 0, Lock: WifiLocks.From(Marshal.ReadInt32(row, NearbySignIn), Marshal.ReadInt32(row, NearbyCipher))));
        return own is not (null or WifiLock.None or WifiLock.EncryptedOpen) && nearby.Exists(w => w.Name == name && !w.IsSecured && w.Lock == WifiLock.None);
    }

    private static List<T> ReadList<T>(IntPtr list, int size, Func<IntPtr, T> read)
    {
        try
        {
            return [.. Enumerable.Range(0, Marshal.ReadInt32(list)).Select(i => read(list + ListHeader + i * size))];
        }
        finally
        {
            WlanFreeMemory(list);
        }
    }

    private static Guid ReadGuid(IntPtr place) => Marshal.PtrToStructure<Guid>(place);

    private static string ReadName(IntPtr place)
    {
        var name = new byte[Math.Clamp(Marshal.ReadInt32(place), 0, 32)];
        Marshal.Copy(place + 4, name, 0, name.Length);
        return Encoding.UTF8.GetString(name);
    }

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr session);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanCloseHandle(IntPtr session, IntPtr reserved);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void WlanFreeMemory(IntPtr memory);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanEnumInterfaces(IntPtr session, IntPtr reserved, out IntPtr list);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanQueryInterface(IntPtr session, ref Guid adapter, int question, IntPtr reserved, out int size, out IntPtr answer, IntPtr type);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanGetProfileList(IntPtr session, ref Guid adapter, IntPtr reserved, out IntPtr list);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanGetProfile(IntPtr session, ref Guid adapter, string name, IntPtr reserved, out IntPtr xml, ref uint flags, IntPtr access);

    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanDeleteProfile(IntPtr session, ref Guid adapter, string name, IntPtr reserved);

    [DllImport("wlanapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WlanGetAvailableNetworkList(IntPtr session, ref Guid adapter, uint flags, IntPtr reserved, out IntPtr list);
}
