using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// What Network shows about a problem on Home
public sealed partial class NetworkPages
{
    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates) => !WasScanned ? null : problem switch
    {
        "network.doors.gone" => Doors().Only("Their programs are gone"),
        "network.doors.new" => Doors().Only("New").WithoutButtons(),
        "network.devices.new" => Devices().Only("New"),
        "network.saved-wifi.open" => SavedWifis().Only("No password, joined by itself"),
        "network.router.risky" => Router().Only("Attackers look for these"),
        "network.guard.old-list" => Attackers().Only(string.Empty),
        "network.lookups.changed" => Lookups().Only("Who finds websites for this PC"),
        "network.proxy.changed" => Lookups().Only("Detour of web traffic"),
        "security.network.exposed-listeners" => WaitingPrograms().Only("From your network"),
        "security.hosts.custom-entries" => WaitingPrograms().Only("Changed web addresses"),
        _ when problem.StartsWith("network.wifi.", StringComparison.Ordinal) => ThisWifi().Only("May be a fake", string.Empty),
        _ when problem.StartsWith("decl.security.", StringComparison.Ordinal) => WaitingPrograms().Only("From your network"),
        _ => null
    };
}
