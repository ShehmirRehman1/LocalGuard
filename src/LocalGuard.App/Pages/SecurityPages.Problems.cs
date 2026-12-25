using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

// What Security shows about a problem on Home
public sealed partial class SecurityPages
{
    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates)
    {
        if (OpenHoles.Find(h => $"advisory.{h.Item.AdvisoryId}.{h.Item.ProductName}" == problem).Item is { } hole) return HolePage(hole).Only(string.Empty, "Known holes", "Attacks");
        List<Group> groups = [];
        switch (problem)
        {
            case "security.startup.unusual": groups.AddGroup(string.Empty, StartApps.Where(a => a.Item.IsUnusual).Select(AppRow)); break;
            case "security.startup.unsigned": groups.AddGroup(string.Empty, StartApps.Where(a => a.Item is { IsAuthenticodeSigned: false, IsUnusual: false, IsSwitchedOff: false }).Select(AppRow)); break;
            case "security.services.unsigned": groups.AddGroup(string.Empty, Services.Where(s => s.Item.IsAuthenticodeSigned == false).Select(ServiceRow)); break;
            case "security.extensions.outside-store": groups.AddGroup(string.Empty, BrowserAddOns.Where(e => e.Item.IsOutsideStore && e.Item.IsOn != false).Select(AddOnRow)); break;
            default: return null;
        }

        return new Page { Kind = PageKind.One, Title = string.Empty, Groups = groups };
    }
}
