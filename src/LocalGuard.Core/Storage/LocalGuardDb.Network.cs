using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Storage;

/// <summary>What a person can say is fine.</summary>
public enum NetworkNews
{
    Devices,
    Doors,
    Wifi,
    Lookups,
    Proxy
}

/// <summary>What LocalGuard remembers about networks, to notice what is new or different.</summary>
public sealed partial class LocalGuardDb
{
    private const string OwnKind = "own", DeviceKind = "device", DoorKind = "door", WifiKind = "wifi", LookupKind = "lookups", ProxyKind = "proxy";

    /// <summary>For things that do not belong to one network.</summary>
    private const string ThisPc = "";

    /// <summary>Says that there was a first look, also when it found nothing.</summary>
    private const string FirstLook = "*";

    private sealed record Known(string Value, DateTimeOffset FirstSeen, bool IsAccepted);

    public bool IsOwnNetwork(string? networkKey) => networkKey is not null && ReadKnown(networkKey, OwnKind).Count > 0;

    /// <summary>When it is no longer their own, everything known about it is forgotten.</summary>
    public void SetOwnNetwork(string networkKey, bool isOwn)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(networkKey);
        if (isOwn) SaveKnown(networkKey, OwnKind, FirstLook, new Known(string.Empty, DateTimeOffset.UtcNow, true));
        else ForgetNetwork(networkKey);
    }

    /// <summary>Compares a network with the time before, marks what is new or different, and remembers the rest.</summary>
    public void RememberNetwork(NetworkInfo network, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(network);
        if (network.Current is { IsOwn: true, NetworkKey: { } own })
        {
            CompareList(own, DeviceKind, network.Devices, d => d.HardwareAddress, now, (device, known) => (device.IsNew, device.FirstSeenUtc) = (!known.IsAccepted, known.FirstSeen));
        }

        CompareList(ThisPc, DoorKind, network.Doors.FindAll(d => !d.IsGone), KeyOf, now, (door, known) => door.IsNew = !known.IsAccepted);
        CompareWifi(network, now);
        if (network is { Lookups: { } lookups, Current.NetworkKey: { } key } && !lookups.CanUndo) lookups.HasChanged = HasChanged(key, LookupKind, ValueOf(lookups), now);
        if (network.Proxy is { } proxy) proxy.HasChanged = HasChanged(ThisPc, ProxyKind, ValueOf(proxy), now);
    }

    /// <summary>The person says that this is fine.</summary>
    /// <param name="item">One device or door, or null for all of them.</param>
    public void AcceptNetworkNews(NetworkNews what, NetworkInfo network, string? item = null)
    {
        ArgumentNullException.ThrowIfNull(network);
        var now = DateTimeOffset.UtcNow;
        var key = network.Current?.NetworkKey;
        switch (what)
        {
            case NetworkNews.Devices when key is not null:
                foreach (var device in network.Devices.Where(d => item is null || d.HardwareAddress == item)) SaveKnown(key, DeviceKind, device.HardwareAddress, new Known(string.Empty, device.FirstSeenUtc ?? now, true));
                break;
            case NetworkNews.Doors:
                foreach (var door in network.Doors.Where(d => item is null || KeyOf(d) == item)) SaveKnown(ThisPc, DoorKind, KeyOf(door), new Known(string.Empty, now, true));
                break;
            case NetworkNews.Wifi when network.Wifi is { } wifi:
                SaveKnown(ThisPc, WifiKind, wifi.NetworkName, new Known(ValueOf(wifi.Lock, key), now, true));
                break;
            case NetworkNews.Lookups when key is not null && network.Lookups is { } lookups:
                SaveKnown(key, LookupKind, FirstLook, new Known(ValueOf(lookups), now, true));
                break;
            case NetworkNews.Proxy when network.Proxy is { } proxy:
                SaveKnown(ThisPc, ProxyKind, FirstLook, new Known(ValueOf(proxy), now, true));
                break;
        }
    }

    /// <summary>The name under which a door is remembered.</summary>
    public static string KeyOf(FirewallDoor door)
    {
        ArgumentNullException.ThrowIfNull(door);
        return door.Program.Length > 0 ? door.Program.ToUpperInvariant() : $"|{door.Name}";
    }

    private void CompareList<T>(string scope, string kind, IReadOnlyCollection<T> now, Func<T, string> keyOf, DateTimeOffset time, Action<T, Known> tell)
    {
        var before = ReadKnown(scope, kind);
        var isFirstLook = before.Count == 0;
        if (isFirstLook) SaveKnown(scope, kind, FirstLook, new Known(string.Empty, time, true));
        foreach (var item in now)
        {
            if (!before.TryGetValue(keyOf(item), out var known))
            {
                known = new Known(string.Empty, time, isFirstLook);
                SaveKnown(scope, kind, keyOf(item), known);
            }

            tell(item, known);
        }
    }

    // The old state stays the right one until the person says otherwise. A fake Wi-Fi does not become normal by waiting
    private void CompareWifi(NetworkInfo network, DateTimeOffset now)
    {
        if (network.Wifi is not { NetworkName.Length: > 0 } wifi) return;
        var router = network.Current?.NetworkKey;
        (WifiLock? Lock, string Router) before = ReadKnown(ThisPc, WifiKind).TryGetValue(wifi.NetworkName, out var known) ? Split(known.Value) : (null, string.Empty);
        wifi.StrongerLockBefore = wifi.Lock < before.Lock ? before.Lock : null;
        wifi.HasOtherRouter = router is not null && before.Router.Length > 0 && before.Router != router;
        if (wifi.StrongerLockBefore is null && !wifi.HasOtherRouter) SaveKnown(ThisPc, WifiKind, wifi.NetworkName, new Known(ValueOf(wifi.Lock ?? before.Lock, router ?? before.Router), known?.FirstSeen ?? now, true));

        static (WifiLock?, string) Split(string value)
        {
            var parts = value.Split('|', 2);
            return (Enum.TryParse<WifiLock>(parts[0], out var kind) ? kind : null, parts.Length > 1 ? parts[1] : string.Empty);
        }
    }

    private bool HasChanged(string scope, string kind, string value, DateTimeOffset now)
    {
        if (ReadKnown(scope, kind).TryGetValue(FirstLook, out var known)) return known.Value != value;
        SaveKnown(scope, kind, FirstLook, new Known(value, now, true));
        return false;
    }

    private static string ValueOf(WifiLock? kind, string? router) => $"{kind}|{router}";

    private static string ValueOf(LookupSettings lookups) => string.Join(',', lookups.Servers.Select(s => s.ServerAddress).Order(StringComparer.Ordinal));

    private static string ValueOf(ProxySettings proxy) => $"{proxy.ProxyAddress}|{proxy.ScriptAddress}";

    private Dictionary<string, Known> ReadKnown(string scope, string kind)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT item, value, first_seen_utc, is_accepted FROM network_known WHERE scope = $scope AND kind = $kind;";
        cmd.Parameters.AddWithValue("$scope", scope);
        cmd.Parameters.AddWithValue("$kind", kind);
        using var rows = cmd.ExecuteReader();
        var known = new Dictionary<string, Known>(StringComparer.Ordinal);
        while (rows.Read()) known[rows.GetString(0)] = new Known(rows.GetString(1), DateTimeOffset.Parse(rows.GetString(2), CultureInfo.InvariantCulture), rows.GetInt64(3) != 0);
        return known;
    }

    private void SaveKnown(string scope, string kind, string item, Known known)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO network_known (scope, kind, item, value, first_seen_utc, is_accepted) VALUES ($scope, $kind, $item, $value, $seen, $accepted);";
        cmd.Parameters.AddWithValue("$scope", scope);
        cmd.Parameters.AddWithValue("$kind", kind);
        cmd.Parameters.AddWithValue("$item", item);
        cmd.Parameters.AddWithValue("$value", known.Value);
        cmd.Parameters.AddWithValue("$seen", known.FirstSeen.ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$accepted", known.IsAccepted ? 1 : 0);
        cmd.ExecuteNonQuery();
    }

    private void ForgetNetwork(string scope)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM network_known WHERE scope = $scope;";
        cmd.Parameters.AddWithValue("$scope", scope);
        cmd.ExecuteNonQuery();
    }
}
