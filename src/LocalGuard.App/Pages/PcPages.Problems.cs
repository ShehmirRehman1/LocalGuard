using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// What This PC shows about a problem on Home
public sealed partial class PcPages
{
    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates) => _pc.Scan is null ? null : problem switch
    {
        "diagnostics.path.missing" => PathPage().Only("Not there any more"),
        "diagnostics.path.shadowing" => PathPage().Only("Commands that exist more than once").WithoutButtons(),
        "hardware.reliability.crashes" => Crashes().Only("Apps, last 7 days"),
        "hardware.reliability.unexpected-shutdowns" => Crashes().Only("Shutdowns nobody asked for, last 30 days"),
        "hardware.drivers.unsigned" => new Page { Kind = PageKind.One, Title = string.Empty, Groups = DriverGroup(d => d.IsSigned == false) },
        "recovery.restore-disabled" => RestorePoints().Only(),
        _ when problem.StartsWith("decl.drivers.", StringComparison.Ordinal) => new Page { Kind = PageKind.One, Title = string.Empty, Groups = DriverGroup(d => d.IsAgingThirdPartyDriver) },
        _ => null
    };

    private List<Group> DriverGroup(Func<DriverInfo, bool> isWanted)
    {
        List<Group> groups = [];
        groups.AddGroup(string.Empty, AllDrivers.Where(d => isWanted(d.Item)).Select(DriverRow));
        return groups;
    }
}
