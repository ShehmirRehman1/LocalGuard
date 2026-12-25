using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.Pages;

/// <summary>The pages about one update, one result, and one app that crashes or goes back.</summary>
public sealed partial class UpdatesPages
{
    private const string AsUsual = "Always";
    private const string SkipThis = "Skip this one";
    private const int PointsAtFirst = 8;
    private const string NotInstalled = "Not installed"; // what Windows says about its own updates
    private const string NeverUpdate = "Never";

    private Page AppPage(string key)
    {
        if (_updates.Find(key) is not { } item) return PageParts.Gone("Nothing waits any more");
        var update = item.Update;
        var hole = _updates.HoleOf(update);
        List<Group> groups = [];
        groups.AddGroup(string.Empty, FactsOf(item));
        if (update.HasNewerByFreshInstall) groups.Add(new Group("Good to know", [new TextRow("newer", $"{update.FreshInstallVersion} is out too. For that one, uninstall the app and install it again.")]));
        AddNews(groups, update);
        if (hole is not null) groups.AddHoles(_shell, hole);
        groups.Add(new Group(string.Empty, [RuleRow(NameOf(update), update.Source, update.Id, update.AvailableVersion)]));
        groups.AddGroup(string.Empty, LinksOf(update));
        groups.AddTechnical(_shell, NamesOf(update));

        var isBusy = _updates.Doing.TryGetValue(key, out var doing);
        return new Page
        {
            Kind = PageKind.One, Picture = PictureOf(update), Icon = IconOf(update), Title = NameOf(update), Groups = groups,
            Lead = isBusy ? $"{doing}…" : NeedsWords(item) ? item.Reason : string.Empty,
            Buttons = item.Disposition switch
            {
                PlanItemDisposition.NeedsFreshInstall => _shell.Buttons(new PageButton("Open Apps", () => _shell.OpenPage(AppGuide.PathTo("Uninstall")))),
                PlanItemDisposition.KeepsFailing or PlanItemDisposition.DeferredByLock => _shell.Buttons(new PageButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key))),
                _ => UpdatesViewModel.CanInstall(item) ? _shell.Buttons(new PageButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key))) : _shell.Buttons()
            }
        };
    }

    /// <summary>The row says why it waits. Only these need more than that.</summary>
    private static bool NeedsWords(MaintenancePlanItem item) => item.Disposition is PlanItemDisposition.KeepsFailing or PlanItemDisposition.NeedsFreshInstall or PlanItemDisposition.DeferredByLock or PlanItemDisposition.SkippedOverlap;

    private static IEnumerable<Row> FactsOf(MaintenancePlanItem item)
    {
        var update = item.Update;
        if (update.CurrentVersion != NotInstalled) yield return PageParts.Fact("Installed", update.CurrentVersion);
        yield return PageParts.Fact("New", update.IsPreRelease ? $"{update.AvailableVersion}, not finished yet" : update.AvailableVersion);
        if (update.ReleasedUtc is { } day) yield return PageParts.Fact("Released", Details.ReleaseDay(day));
        if (item.ReadyUtc is { } ready) yield return PageParts.Fact("Installs itself from", Details.Day(ready));
        yield return PageParts.Fact("Comes from", SourceNames.Title(update.Source));
        if (update.RequiresElevation) yield return PageParts.Fact("Asks for permission", "Yes");
    }

    private IEnumerable<Row> LinksOf(PendingUpdateItem update)
    {
        if (_updates.NewsAbout(update)?.Page is { } page) yield return _shell.Web("page", ButtonNames.OpenMakersPage, page);
        if (update.PageUrl is { Length: > 0 } url) yield return _shell.Web("web", ButtonNames.WebPage, url);
        if (update.InstallFolder is { Length: > 0 } folder) yield return _shell.Folder("folder", ButtonNames.OpenInstallFolder, folder);
    }

    private static IEnumerable<Row> NamesOf(PendingUpdateItem update)
    {
        if (NameOf(update) != update.Name && update.Name != update.Id) yield return new TextRow("name", update.Name);
        yield return PageParts.Fact("Name at its source", update.Id);
    }

    /// <summary>What to do with the updates of one app. The page of an installed app shows the same row.</summary>
    /// <param name="offered">The waiting version, or null.</param>
    internal ChoiceRow RuleRow(string name, string source, string id, string? offered)
    {
        var rule = _updates.RuleOf(source, id);
        List<string> options = [AsUsual, .. offered is not null || rule?.Rule == UpdateRule.SkipVersion ? new[] { SkipThis } : [], NeverUpdate];
        var chosen = rule?.Rule switch { UpdateRule.Never => NeverUpdate, UpdateRule.SkipVersion => SkipThis, _ => AsUsual };
        return new ChoiceRow("rule", ButtonNames.UpdateThisApp, options, chosen, picked =>
        {
            if (picked == chosen) return;
            var wanted = picked switch { NeverUpdate => UpdateRule.Never, SkipThis => UpdateRule.SkipVersion, _ => UpdateRule.AsUsual };
            _updates.SetRule(source, id, wanted, offered);
            _shell.Notify(wanted switch
            {
                UpdateRule.Never => $"{name} is never updated.",
                UpdateRule.SkipVersion => $"{name} {offered} is skipped. The next version is offered again.",
                _ => $"{name} gets its updates again."
            }, ToastSeverity.Info);
        });
    }

    /// <summary>Only an update that somebody opened is asked about.</summary>
    public void Opened(string path)
    {
        if (path.StartsWith(One, StringComparison.Ordinal) && _updates.Find(path[One.Length..])?.Update is { } update && WhatsNewReader.CanRead(update.Source)) _updates.AskWhatIsNew(update);
    }

    /// <summary>The first points of the maker's own notes. Nothing is there when the maker wrote none.</summary>
    private void AddNews(List<Group> groups, PendingUpdateItem update)
    {
        if (!WhatsNewReader.CanRead(update.Source)) return;
        var news = _updates.NewsAbout(update);
        if (news is null) groups.Add(new Group(ButtonNames.ShowWhatsNew, [new Row("asking", "From its maker") { Busy = "Asking" }]));
        else if (news.Problem is { } problem) groups.Add(new Group(ButtonNames.ShowWhatsNew, [new Row("problem", problem) { Button = _shell.RowButton(ButtonNames.TryAgain, () => { _updates.AskAgain(update); return Task.CompletedTask; }) }]));
        else if (NewsLines.Of(news.Text) is { Count: > 0 } lines) groups.Add(new Group(ButtonNames.ShowWhatsNew, lines.Select((line, i) => new TextRow($"{i}", line.Text) { IsHeading = line.IsHeading })) { IsPoints = true, First = PointsAtFirst });
    }

    private Page ResultPage(BatchExecutionItem result)
    {
        var key = $"{result.Source}:{result.Id}";
        var canRetry = result.Outcome != "Succeeded" && _updates.Find(key) is not null;
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(result.Name, result.Id), Title = result.Name, Lead = InShort(result).Text,
            Buttons = _shell.Buttons(canRetry ? new PageButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key)) : null),
            Groups = result.Details.Length == 0 ? [] : [new Group("What happened", [new TextRow("details", result.Details)])]
        };
    }

    private Page CrashPage(UpdateTrouble app)
    {
        var record = _updates.History.FirstOrDefault(r => r.CanRollbackNow && r.PackageName.Equals(app.Name, StringComparison.OrdinalIgnoreCase) && r.NewVersion == app.NewVersion);
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(app.Name, null), Title = app.Name, Lead = "It started to crash after its update.",
            Buttons = _shell.Buttons(record is null ? null : new PageButton(ButtonNames.GoBack, () => _updates.GoBackAsync(record))),
            Groups =
            [
                new Group(string.Empty,
                [
                    PageParts.Fact("Crashes since then", $"{app.Crashes}", Tone.Bad), PageParts.Fact("Last crash", Details.When(app.LastCrashUtc)), PageParts.Fact("Updated", Details.Day(app.UpdatedUtc)),
                    PageParts.Fact("Version before", app.PreviousVersion), PageParts.Fact("Version now", app.NewVersion), PageParts.Fact("Comes from", SourceNames.Title(app.Source))
                ])
            ]
        };
    }
}
