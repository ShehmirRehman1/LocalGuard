namespace LocalGuard.Core.Models;

/// <summary>The network this PC is in, how safe it is, and who may reach the PC.</summary>
public sealed class NetworkInfo
{
    /// <summary>Null when the PC is in no network, or when Windows did not say.</summary>
    public CurrentNetwork? Current { get; set; }

    /// <summary>Null when the PC does not use Wi-Fi now.</summary>
    public WifiConnection? Wifi { get; set; }
    public List<SavedWifi> SavedWifis { get; set; } = [];

    /// <summary>Who turns web names into addresses. Null when it could not be read.</summary>
    public LookupSettings? Lookups { get; set; }
    public ProxySettings? Proxy { get; set; }
    public List<FirewallDoor> Doors { get; set; } = [];
    public NetworkGuard Guard { get; set; } = new();

    /// <summary>Null when the router was not asked or gave no answer.</summary>
    public RouterInfo? Router { get; set; }
    public List<NetworkDevice> Devices { get; set; } = [];
}

public sealed class CurrentNetwork
{
    public string NetworkName { get; set; } = string.Empty;

    /// <summary>Made from the hardware address of the router, so another network with the same name is not mistaken for this one. Null when that address is not known.</summary>
    public string? NetworkKey { get; set; }
    public bool IsWifi { get; set; }

    /// <summary>Whether Windows treats it as public. Null when Windows did not say.</summary>
    public bool? IsPublic { get; set; }

    /// <summary>The person marked it as their own. Only then the router and the devices are looked at.</summary>
    public bool IsOwn { get; set; }
    public string RouterAddress { get; set; } = string.Empty;
}

/// <summary>How a Wi-Fi is locked, weakest first.</summary>
public enum WifiLock
{
    None = 0,
    Wep = 1,
    Wpa = 2,

    /// <summary>No password, but nobody nearby can listen in.</summary>
    EncryptedOpen = 3,
    Wpa2 = 4,
    Wpa3 = 5
}

public sealed class WifiConnection
{
    public string NetworkName { get; set; } = string.Empty;

    /// <summary>Null when Windows did not say, for example because location access is off.</summary>
    public WifiLock? Lock { get; set; }
    public int? SignalPercent { get; set; }

    /// <summary>A Wi-Fi nearby has the same name and no password. Null when the Wi-Fis nearby could not be read.</summary>
    public bool? HasOpenTwin { get; set; }

    /// <summary>The better lock that a Wi-Fi with this name had before, or null when it is not weaker now.</summary>
    public WifiLock? StrongerLockBefore { get; set; }

    /// <summary>A Wi-Fi with this name was used before, but with another router.</summary>
    public bool HasOtherRouter { get; set; }
}

public sealed class SavedWifi
{
    public string NetworkName { get; set; } = string.Empty;
    public WifiLock? Lock { get; set; }
    public bool JoinsByItself { get; set; }
}

public sealed class LookupSettings
{
    public List<LookupServer> Servers { get; set; } = [];

    /// <summary>All servers block known harmful websites.</summary>
    public bool IsSafe { get; set; }

    /// <summary>The network gives the servers. False when somebody has set them on this PC.</summary>
    public bool IsAutomatic { get; set; }

    /// <summary>LocalGuard has set them and knows what was there before.</summary>
    public bool CanUndo { get; set; }

    /// <summary>They are different from the last time in the same network, and LocalGuard did not do it.</summary>
    public bool HasChanged { get; set; }
}

public sealed class LookupServer
{
    public string ServerAddress { get; set; } = string.Empty;

    /// <summary>Empty when it is not known.</summary>
    public string Owner { get; set; } = string.Empty;

    /// <summary>Null when this Windows cannot say.</summary>
    public bool? IsEncrypted { get; set; }
}

public sealed class ProxySettings
{
    /// <summary>Web traffic takes a detour over this server. Empty when it does not.</summary>
    public string ProxyAddress { get; set; } = string.Empty;

    /// <summary>A file on the network that decides about the detour. Empty when there is none.</summary>
    public string ScriptAddress { get; set; } = string.Empty;
    public bool HasChanged { get; set; }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsOn => ProxyAddress.Length > 0 || ScriptAddress.Length > 0;
}

/// <summary>A program that the firewall lets others reach.</summary>
public sealed class FirewallDoor
{
    public string Name { get; set; } = string.Empty;

    /// <summary>Empty when the rules are for a port and not for one program.</summary>
    public string Program { get; set; } = string.Empty;
    public List<string> RuleIds { get; set; } = [];

    /// <summary>In words, such as "TCP, port 8080".</summary>
    public List<string> Openings { get; set; } = [];

    /// <summary>The program is no longer on this PC, but its door is still open.</summary>
    public bool IsGone { get; set; }

    /// <summary>Any program can replace files there without asking.</summary>
    public bool IsInUserFolder { get; set; }

    /// <summary>Also open in cafés, hotels and other networks of strangers.</summary>
    public bool IsOpenInPublic { get; set; }

    /// <summary>It came after the first look, and the person has not said yet that it is fine.</summary>
    public bool IsNew { get; set; }
}

/// <summary>What LocalGuard told Windows to block.</summary>
public sealed class NetworkGuard
{
    /// <summary>Nobody gets in from public networks, whatever the doors say. Null when it could not be read.</summary>
    public bool? IsPublicLocked { get; set; }

    /// <summary>Null while known attackers are not blocked.</summary>
    public BadNetworksState? BadNetworks { get; set; }
    public List<CutOffProgram> CutOff { get; set; } = [];
}

/// <param name="Count">How many networks are blocked.</param>
/// <param name="ListDate">When the list was made.</param>
public sealed record BadNetworksState(int Count, DateOnly ListDate)
{
    /// <summary>New bad networks appear all the time.</summary>
    public bool IsOld(DateTimeOffset now) => now.UtcDateTime.Date - ListDate.ToDateTime(TimeOnly.MinValue) > TimeSpan.FromDays(30);
}

/// <summary>A program that may not use the network.</summary>
public sealed class CutOffProgram
{
    public string Name { get; set; } = string.Empty;
    public string Program { get; set; } = string.Empty;
    public string RuleId { get; set; } = string.Empty;

    /// <summary>The program is no longer at this place. After an update an app can be in another folder, and is back online then.</summary>
    public bool IsGone { get; set; }
}

public sealed class RouterInfo
{
    public string DeviceName { get; set; } = string.Empty;
    public string Maker { get; set; } = string.Empty;
    public string Model { get; set; } = string.Empty;

    /// <summary>Devices can open doors to the internet by themselves (UPnP). False when the router did not offer it.</summary>
    public bool OpensDoorsByItself { get; set; }
    public List<RouterDoor> Doors { get; set; } = [];
}

/// <summary>A way from the internet through the router to one device.</summary>
public sealed class RouterDoor
{
    public int Port { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public string TargetAddress { get; set; } = string.Empty;
    public int TargetPort { get; set; }
    public string DoorName { get; set; } = string.Empty;

    /// <summary>Attackers search the whole internet for this kind of door.</summary>
    public bool IsRisky { get; set; }
}

public sealed class NetworkDevice
{
    /// <summary>Empty when it does not tell its name.</summary>
    public string DeviceName { get; set; } = string.Empty;

    /// <summary>Empty when it is not known.</summary>
    public string Maker { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string HardwareAddress { get; set; } = string.Empty;

    /// <summary>It uses a made-up hardware address, as phones do, so its maker cannot be known.</summary>
    public bool HidesItsMaker { get; set; }
    public bool IsRouter { get; set; }
    public bool IsThisPc { get; set; }

    /// <summary>It came after the first look, and the person has not said yet that they know it.</summary>
    public bool IsNew { get; set; }
    public DateTimeOffset? FirstSeenUtc { get; set; }
}
