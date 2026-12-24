using System.Xml;
using System.Xml.Linq;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Network;

/// <summary>How well a Wi-Fi is locked, from the numbers and words of Windows.</summary>
public static class WifiLocks
{
    private const int NoCipher = 0, Tkip = 2;

    /// <param name="signIn">DOT11_AUTH_ALGORITHM of Windows.</param>
    /// <param name="cipher">DOT11_CIPHER_ALGORITHM of Windows.</param>
    /// <returns>Null when this kind is not known here.</returns>
    public static WifiLock? From(int signIn, int cipher) => signIn switch
    {
        1 or 2 => cipher == NoCipher ? WifiLock.None : WifiLock.Wep,
        3 or 4 or 5 => WifiLock.Wpa,
        6 or 7 => cipher == Tkip ? WifiLock.Wpa : WifiLock.Wpa2,
        8 or 9 or 11 => WifiLock.Wpa3,
        10 => WifiLock.EncryptedOpen,
        _ => null
    };

    /// <param name="xml">What Windows saved about a Wi-Fi. The password in it is not asked for and not read.</param>
    public static SavedWifi? ReadProfile(string name, string xml)
    {
        try
        {
            var profile = XDocument.Parse(xml);
            string Value(string part) => profile.Descendants().FirstOrDefault(e => e.Name.LocalName == part)?.Value.Trim().ToUpperInvariant() ?? string.Empty;
            var cipher = Value("encryption") switch { "NONE" => NoCipher, "TKIP" => Tkip, _ => 4 };
            var signIn = Value("authentication") switch
            {
                "OPEN" or "SHARED" => 1, "WPA" or "WPAPSK" => 3, "WPA2" or "WPA2PSK" => 7, "WPA3SAE" or "WPA3" or "WPA3ENT" or "WPA3ENT192" => 9, "OWE" => 10, _ => 0
            };
            return new SavedWifi { NetworkName = name, Lock = From(signIn, cipher), JoinsByItself = Value("connectionMode") == "AUTO" };
        }
        catch (XmlException)
        {
            // Quiet: the caller counts it as not readable
            return null;
        }
    }

    public static string Describe(WifiLock? kind) => kind switch
    {
        WifiLock.None => "No password", WifiLock.Wep => "WEP, broken", WifiLock.Wpa => "WPA, outdated", WifiLock.EncryptedOpen => "No password, but encrypted",
        WifiLock.Wpa2 => "WPA2, good", WifiLock.Wpa3 => "WPA3, best", _ => "Unknown"
    };
}
