using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.App.Pages;

/// <summary>Apps that are there twice, and what removed apps left behind.</summary>
public sealed partial class AppsPages
{
    private Row CopiesRow(SoftwareOverlap overlap) => new($"copies:{overlap.CanonicalId}", $"{overlap.DisplayName} is installed {(overlap.Installations.Count == 2 ? "twice" : $"{overlap.Installations.Count} times")}")
    {
        Picture = _pictures.For(overlap.DisplayName, null), Path = Copies + overlap.CanonicalId
    };

    private Page Twice()
    {
        List<Group> groups = [];
        groups.AddGroup("They get in each other's way", Inventory.Overlaps.Where(o => o.IsConflict).Select(CopiesRow), Tone.Wait, most: 6);
        groups.AddGroup("Harmless", Inventory.Overlaps.Where(o => !o.IsConflict).Select(CopiesRow), most: 6);
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.Duplicates, Groups = groups,
            Lead = _shell.Lead(groups.Count > 0 ? "Two copies of an app can overwrite each other's updates." : WhyUnknown("SoftwareInventory.Overlaps") is { } why ? $"This could not be fully checked. {why}" : "No app is installed more than once.")
        };
    }

    private Page CopiesPage(string id)
    {
        if (Inventory.Overlaps.Find(o => o.CanonicalId == id) is not { } overlap) return PageParts.Gone("Only one copy is left", "The last scan did not find a second one any more.");
        var keep = AppsViewModel.CopyToKeep(overlap);
        var rows = overlap.Installations.Select((copy, i) =>
        {
            var app = _apps.Find(copy);
            var isKept = ReferenceEquals(copy, keep);
            return new Row($"{i}", $"{SourceIdToDisplayNameConverter.Format(copy.Source)} {copy.Version}")
            {
                Path = app is null ? null : One + app.Key, Value = isKept ? "Keep" : string.Empty, Tone = isKept ? Tone.Good : Tone.Quiet, Busy = app is null ? string.Empty : _apps.Doing.GetValueOrDefault(app.Key, string.Empty),
                Button = isKept || app is null || !_apps.CanUninstall(app) ? null : _shell.RowButton(ButtonNames.Uninstall, () => _apps.UninstallAsync(app.Key))
            };
        });
        List<Group> groups = [new Group("Copies", rows) { Footer = "To keep both, open one of them and let it stay at its version." }];
        groups.AddGroup("Why", new[] { overlap.Explanation, overlap.Recommendation }.Where(t => t.Length > 0).Distinct(StringComparer.Ordinal).Select((t, i) => new TextRow($"{i}", t)));
        return new Page { Kind = PageKind.One, Picture = _pictures.For(overlap.DisplayName, null), Title = overlap.DisplayName, Lead = _shell.Lead(overlap.IsConflict ? "Two copies get in each other's way." : "It is listed more than once."), Buttons = _shell.Buttons(), Groups = groups };
    }

    private Page LeftoversPage()
    {
        var left = _apps.Leftovers;
        var canChange = _shell.Work() is null;
        List<Group> groups = [];
        groups.AddGroup($"Left by {left.From}", left.Found.Select(f => new TickRow(f.Path, $"{LeftoversViewModel.Describe(f.Kind)}, {LeftoversViewModel.Name(f.Kind, f.Shown)}", left.IsChosen(f), on => { if (canChange) left.Choose(f, on); }) { Value = LeftoversViewModel.SizeOf(f.Kind, f.SizeBytes) }),
            Tone.Wait, footer: "Settings are not ticked. They can hold accounts, saved games or your own files.");
        groups.AddGroup("Moved aside", left.SetAside.OrderByDescending(s => s.Info.SetAsideUtc).Select(s => new Row(s.Id, s.Info.AppName)
        {
            Picture = _pictures.For(s.Info.AppName, null), Value = LeftoversViewModel.Describe(s.Info.Kind), Path = Aside + s.Id
        }), most: 6, footer: "These still take space. Delete them for good when nothing is missing.");
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Leftovers, Groups = groups,
            Title = left.Found.Count > 0 ? $"{PageParts.Count(left.Found.Count, "thing")} left behind" : left.SetAside.Count > 0 ? $"{PageParts.Count(left.SetAside.Count, "leftover")} moved aside" : "Nothing left behind",
            Lead = _shell.Lead(left.Found.Count > 0 ? "Nothing is deleted yet. You can put everything back." : "LocalGuard looks for leftovers each time you uninstall an app here."),
            Buttons = _shell.Buttons(left.ChosenCount > 0 ? new PageButton($"{ButtonNames.MoveTickedAside} ({left.ChosenCount})", left.MoveAsideAsync) : null)
        };
    }

    private Page AsidePage(string id)
    {
        if (_apps.Leftovers.SetAside.FirstOrDefault(s => s.Id == id) is not { } item) return PageParts.Gone("It is no longer here", "It was put back or deleted.");
        var info = item.Info;
        var size = LeftoversViewModel.SizeOf(info.Kind, info.SizeBytes);
        List<Row> facts = [PageParts.Fact(info.Kind == LeftoverKind.FirewallRule ? "Turned off" : "Moved aside", Details.When(info.SetAsideUtc))];
        if (size.Length > 0) facts.Add(PageParts.Fact("Size", size));
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(info.AppName, null), Title = info.AppName, Lead = _shell.Lead(LeftoversViewModel.Describe(info.Kind)),
            Buttons = _shell.Buttons(new PageButton(ButtonNames.PutBack, () => _apps.Leftovers.PutBackAsync(item), ButtonRole.Second), new PageButton(ButtonNames.DeleteForGood, () => _apps.Leftovers.DeleteForGoodAsync(item), ButtonRole.Danger)),
            Groups = [new Group(string.Empty, facts), new Group("Where it was", [new TextRow("path", LeftoversViewModel.Name(info.Kind, item.Shown))])]
        };
    }
}
