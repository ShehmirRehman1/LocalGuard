using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>What LocalGuard cannot do alone.</summary>
public sealed partial class UpdatesPages
{
    private List<MaintenancePlanItem> Stuck() => [.. _updates.Plan.Items.Where(i => i.Disposition is PlanItemDisposition.KeepsFailing or PlanItemDisposition.NeedsFreshInstall)];

    // Apps that a maker's update is known for are listed there and not twice
    private List<UncoveredApp> Unwatched() => [.. (_updates.Scan?.Updates.Uncovered ?? []).Where(a => !_updates.Scan!.Updates.FromMakers.Exists(m => m.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase))).OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)];

    private int NeedsYouCount => Stuck().Count + (_updates.Scan?.Updates.FromMakers.Count ?? 0) + Unwatched().Count(a => a.Reason == UncoveredReason.NewerExists);

    /// <summary>What LocalGuard cannot do alone, each with the button that helps.</summary>
    private void AddWhatNeedsThePerson(List<Group> groups)
    {
        groups.AddGroup("From their makers", (_updates.Scan?.Updates.FromMakers ?? []).OrderBy(m => m.Name, StringComparer.CurrentCultureIgnoreCase).Select(m => new Row($"maker.{m.Name}", m.Name)
        {
            Picture = _pictures.For(m.Name, null), Value = m.NewVersion, Path = Maker + m.Name, Button = _shell.RowButton(ButtonNames.UpdateFromMaker, () => _updates.UpdateFromMakerAsync(m))
        }));
        groups.AddGroup("Failed", Stuck().Where(i => i.Disposition == PlanItemDisposition.KeepsFailing).Select(FailedRow), Tone.Wait);
        groups.AddGroup("Uninstall and install again", Stuck().Where(i => i.Disposition == PlanItemDisposition.NeedsFreshInstall).Select(i => HeldRow(i, ChangeOf(i.Update))));
        groups.AddGroup("Update them yourself", Unwatched().Where(a => a.Reason == UncoveredReason.NewerExists).Select(UncoveredRow), footer: "Look for updates in the menu of the app, often under Help.");
    }

    /// <summary>Apps that nobody can say anything about. The Apps page shows it.</summary>
    internal Page Alone()
    {
        List<Group> groups = [];
        groups.AddGroup("Not watched", Unwatched().Where(a => a.Reason is not (UncoveredReason.UpToDate or UncoveredReason.NewerExists)).Select(UncoveredRow));
        groups.AddGroup("Up to date, but they update themselves", Unwatched().Where(a => a.Reason == UncoveredReason.UpToDate).Select(UncoveredRow));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Look, Title = groups.Count == 0 ? "Every app has a source" : TabNames.NoSource, Groups = groups };
    }

    /// <summary>How many apps nobody watches. Home says the same number.</summary>
    internal int AloneCount => Unwatched().Count(a => a.Reason is not (UncoveredReason.UpToDate or UncoveredReason.NewerExists));

    private Page MakerPage(string name)
    {
        if (_updates.Scan?.Updates.FromMakers.Find(m => m.Name == name) is not { } update) return PageParts.Gone("Nothing waits any more");
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(name, null), Title = name, Lead = "Its maker offers a newer version.",
            Buttons = _shell.Buttons(new PageButton(ButtonNames.UpdateFromMaker, () => _updates.UpdateFromMakerAsync(update))),
            Groups =
            [
                new Group(string.Empty,
                [
                    PageParts.Fact("Installed", update.InstalledVersion), PageParts.Fact("New", update.NewVersion), PageParts.Fact("Maker", update.Publisher), PageParts.Fact("Comes from", update.Server),
                    PageParts.Fact("Known since", Details.Day(new DateTimeOffset(update.FirstSeen.ToDateTime(TimeOnly.MinValue))))
                ]),
                new Group(string.Empty, [_shell.Web("page", ButtonNames.OpenMakersPage, update.Page)])
            ]
        };
    }

    private Row FailedRow(MaintenancePlanItem item)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, NameOf(item.Update))
        {
            Picture = PictureOf(item.Update), Value = item.Update.AvailableVersion, Path = One + key, Busy = _updates.Doing.GetValueOrDefault(key, string.Empty),
            Button = _shell.RowButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key))
        };
    }

    private Row UncoveredRow(UncoveredApp app) => new(app.Name + app.Version, AppNames.Shown(app.Name))
    {
        Picture = _pictures.For(app.Name, null), Path = AppsPages.PathOf(app.Name, _updates.Scan?.SoftwareInventory),
        Value = app.Reason == UncoveredReason.NewerExists ? $"{app.Version} → {app.OfferedVersion}" : app.Version
    };
}
