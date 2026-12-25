using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.Pages;

/// <summary>The pages about one update, one result, and one app that crashes or goes back.</summary>
public sealed partial class UpdatesPages
{
    private const string AsUsual = "As usual";
    private const string NotInstalled = "Not installed"; // what Windows says about its own updates
    private const string NeverUpdate = "Never";

    private Page AppPage(string key)
    {
        if (_updates.Find(key) is not { } item) return PageParts.Gone("Nothing waits any more");
        var update = item.Update;
        var hole = _updates.HoleOf(update);
        List<Group> groups =
        [
            new Group(string.Empty, FactsOf(update)),
            new Group(string.Empty, [RuleRow(update.Name, update.Source, update.Id, update.CurrentVersion, update.AvailableVersion)])
        ];
        if (update.HasNewerByFreshInstall) groups.Insert(1, new Group("Good to know", [new TextRow("newer", $"Version {update.FreshInstallVersion} exists too, but it cannot replace the installed one. To get it, uninstall the app first, then install it again.")]));
        if (hole is not null) groups.AddHoles(_shell, hole);
        groups.AddGroup(ButtonNames.ShowWhatsNew, NewsOf(update));
        groups.AddGroup("More", LinksOf(update));

        var isBusy = _updates.Doing.TryGetValue(key, out var doing);
        return new Page
        {
            Kind = PageKind.One, Picture = PictureOf(update), Icon = IconOf(update), Title = NameOf(update), Groups = groups,
            Lead = isBusy ? $"{doing}…" : !UpdatesViewModel.IsReady(item) ? item.Reason : hole?.Summary ?? string.Empty,
            Buttons = item.Disposition switch
            {
                PlanItemDisposition.NeedsFreshInstall => _shell.Buttons(new PageButton("Open Apps", () => _shell.OpenPage(AppGuide.PathTo("Uninstall")))),
                PlanItemDisposition.KeepsFailing or PlanItemDisposition.DeferredByLock => _shell.Buttons(new PageButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key))),
                _ => UpdatesViewModel.CanInstall(item) ? _shell.Buttons(new PageButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key))) : _shell.Buttons()
            }
        };
    }

    private static IEnumerable<Row> FactsOf(PendingUpdateItem update)
    {
        if (update.CurrentVersion != NotInstalled) yield return PageParts.Fact("Installed", update.CurrentVersion);
        yield return PageParts.Fact("New", update.IsPreRelease ? $"{update.AvailableVersion}, not finished yet" : update.AvailableVersion);
        if (update.ReleasedUtc is { } day) yield return PageParts.Fact("Released", Details.Day(day));
        yield return PageParts.Fact("Comes from", SourceNames.Title(update.Source));
        if (update.RequiresElevation) yield return PageParts.Fact("Asks for permission", "Yes");
    }

    private IEnumerable<Row> LinksOf(PendingUpdateItem update)
    {
        if (update.PageUrl is { Length: > 0 } url) yield return _shell.Web("web", ButtonNames.WebPage, url);
        if (update.InstallFolder is { Length: > 0 } folder) yield return _shell.Folder("folder", ButtonNames.OpenInstallFolder, folder);
        if (NameOf(update) != update.Name && update.Name != update.Id) yield return new TextRow("name", update.Name);
        yield return PageParts.Fact("Name at its source", update.Id);
    }

    /// <summary>What to do with the updates of one app. The page of an installed app shows the same row.</summary>
    /// <param name="offered">The waiting version, or null.</param>
    internal ChoiceRow RuleRow(string name, string source, string id, string installed, string? offered)
    {
        var rule = _updates.RuleOf(source, id);
        var stay = $"Stay at {(rule is { Rule: UpdateRule.StayAtVersion, Version.Length: > 0 } ? rule.Version : installed)}";
        var skip = $"Skip {(rule is { Rule: UpdateRule.SkipVersion } ? rule.Version : offered)}";
        List<string> options = [AsUsual, .. offered is not null || rule?.Rule == UpdateRule.SkipVersion ? new[] { skip } : [], stay, NeverUpdate];
        var chosen = rule?.Rule switch { UpdateRule.Never => NeverUpdate, UpdateRule.StayAtVersion => stay, UpdateRule.SkipVersion => skip, _ => AsUsual };
        return new ChoiceRow("rule", ButtonNames.UpdateThisApp, options, chosen, picked =>
        {
            if (picked == chosen) return;
            var wanted = picked == NeverUpdate ? UpdateRule.Never : picked == stay ? UpdateRule.StayAtVersion : picked == skip ? UpdateRule.SkipVersion : UpdateRule.AsUsual;
            _updates.SetRule(source, id, wanted, installed, offered);
            _shell.Notify(wanted switch
            {
                UpdateRule.Never => $"{name} is never updated.",
                UpdateRule.StayAtVersion => $"{name} stays at {installed}.",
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

    private IEnumerable<Row> NewsOf(PendingUpdateItem update)
    {
        if (!WhatsNewReader.CanRead(update.Source)) yield break;
        var news = _updates.NewsAbout(update);
        if (news is null) yield return new Row("asking", "From its maker") { Busy = "Asking" };
        foreach (var (line, i) in (news?.Text ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select((line, i) => (line, i))) yield return new TextRow($"{i}", line);
        if (news?.Problem is { } problem) yield return new Row("problem", problem) { Button = _shell.RowButton(ButtonNames.TryAgain, () => { _updates.AskAgain(update); return Task.CompletedTask; }) };
        if (news?.Page is { } page) yield return _shell.Web("page", ButtonNames.OpenMakersPage, page);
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
