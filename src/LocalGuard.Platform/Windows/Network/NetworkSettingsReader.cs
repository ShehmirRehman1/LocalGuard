using LocalGuard.Core.Models;
using LocalGuard.Core.Network;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Windows.Network;

/// <summary>The network settings that Windows keeps in the registry.</summary>
public sealed class NetworkSettingsReader(IRegistryReader registry)
{
    private const string Adapters = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
    private const string AdaptersV6 = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\";
    private const string AdapterLookups = @"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\";
    private const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string PublicProfile = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
    private const string PublicPolicy = @"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile";

    /// <param name="servers">The servers in use, from Windows.</param>
    /// <param name="encrypted">The servers that Windows asks only encrypted, or null when it did not say.</param>
    public LookupSettings ReadLookups(string adapter, IReadOnlyList<string> servers, IReadOnlyCollection<string> routers, IReadOnlySet<string>? encrypted)
    {
        ArgumentNullException.ThrowIfNull(servers);
        return new LookupSettings
        {
            Servers = [.. servers.Select(s => new LookupServer { ServerAddress = s, Owner = SafeLookups.OwnerOf(s, routers), IsEncrypted = IsEncryptedHere(adapter, s) ? true : encrypted?.Contains(s) })],
            IsSafe = servers.Count > 0 && servers.All(SafeLookups.IsSafe),
            IsAutomatic = !HasOwnServers(Adapters + adapter) && !HasOwnServers(AdaptersV6 + adapter),
            CanUndo = registry.GetValueNames(RegistryArea.Machine, SafeLookups.UndoKeyPath).Any(n => n.Contains(adapter, StringComparison.OrdinalIgnoreCase))
        };
    }

    public ProxySettings ReadProxy() => new()
    {
        ProxyAddress = registry.GetValue(RegistryArea.User, InternetSettings, "ProxyEnable") is int and not 0 ? registry.GetValue(RegistryArea.User, InternetSettings, "ProxyServer") as string ?? string.Empty : string.Empty,
        ScriptAddress = registry.GetValue(RegistryArea.User, InternetSettings, "AutoConfigURL") as string ?? string.Empty
    };

    public Dictionary<string, string> ReadFirewallRules() =>
        registry.GetValueNames(RegistryArea.Machine, FirewallRules.KeyPath)
            .Select(name => (Name: name, Text: registry.GetValue(RegistryArea.Machine, FirewallRules.KeyPath, name) as string))
            .Where(r => r.Text is not null).ToDictionary(r => r.Name, r => r.Text!, StringComparer.Ordinal);

    /// <summary>Whether nobody gets in from public networks. Null when Windows did not show it. A rule of a company counts more than the own setting.</summary>
    public bool? ReadPublicLock()
    {
        if (registry.GetValue(RegistryArea.Machine, PublicProfile, "EnableFirewall") is not int own) return null;
        var isOn = (Policy("EnableFirewall") ?? own) != 0;
        return isOn && (Policy("DoNotAllowExceptions") ?? registry.GetValue(RegistryArea.Machine, PublicProfile, "DoNotAllowExceptions") as int? ?? 0) != 0;

        int? Policy(string name) => registry.GetValue(RegistryArea.Machine, PublicPolicy, name) as int?;
    }

    private bool HasOwnServers(string key) => registry.GetValue(RegistryArea.Machine, key, "NameServer") is string { Length: > 0 };

    private bool IsEncryptedHere(string adapter, string server) =>
        new[] { "Doh", "Doh6" }.Any(kind => registry.GetValue(RegistryArea.Machine, $@"{AdapterLookups}{adapter}\DohInterfaceSettings\{kind}\{server}", "DohFlags") is long and not 0);
}
