using System.Globalization;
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
    private const string NeverUpdate = "Never";

    private Page AppPage(string key)
    {
        if (_updates.Find(key) is not { } item) return PageParts.Gone("Nothing waits any more", "The last look found no newer version for this app.");
        var update = item.Update;
        var hole = _updates.HoleOf(update);
        List<Group> groups =
        [
            new Group(string.Empty, FactsOf(update)),
            new Group(string.Empty, [RuleRow(update.Name, update.Source, update.Id, update.CurrentVersion, update.AvailableVersion)]) { Footer = "An app that stays at a version or never updates gets no security fixes either." }
        ];
        if (update.HasNewerByFreshInstall) groups.Insert(1, new Group("Good to know", [new TextRow("newer", $"Version {update.FreshInstallVersion} exists too, but it cannot replace the installed one. To get it, uninstall the app first, then install it again.")]));
        groups.AddGroup("More", LinksOf(update));

        var isBusy = _updates.Doing.TryGetValue(key, out var doing);
        return new Page
        {
            Kind = PageKind.One, Picture = PictureOf(update), Title = update.Name, Groups = groups,
            Lead = isBusy ? $"{doing}…" : !UpdatesViewModel.IsReady(item) ? item.Update.BlockingReason ?? item.Reason : hole is not null ? hole.Summary : $"Version {update.AvailableVersion} is ready.",
            Buttons = item.Disposition switch
            {
                PlanItemDisposition.NeedsFreshInstall => _shell.Buttons(new PageButton("Open Apps", () => _shell.OpenPage(AppGuide.PathTo("Uninstall")))),
                PlanItemDisposition.KeepsFailing => _shell.Buttons(new PageButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key))),
                _ => UpdatesViewModel.CanInstall(item) ? _shell.Buttons(new PageButton(ButtonNames.Update, () => _updates.UpdateOneAsync(key))) : _shell.Buttons()
            }
        };
    }

    private static IEnumerable<Row> FactsOf(PendingUpdateItem update)
    {
        yield return PageParts.Fact("Installed", update.CurrentVersion);
        yield return PageParts.Fact("New", update.IsPreRelease ? $"{update.AvailableVersion}, not finished yet" : update.AvailableVersion);
        yield return PageParts.Fact("Released", update.ReleasedUtc is { } day ? Details.Day(day) : "Its source does not say");
        yield return PageParts.Fact("Comes from", update.Source);
        yield return PageParts.Fact("Asks for permission", update.RequiresElevation ? "Yes" : "No");
    }

    private IEnumerable<Row> LinksOf(PendingUpdateItem update)
    {
        if (WhatsNewReader.CanRead(update.Source)) yield return new Row("news", ButtonNames.ShowWhatsNew) { Path = News + UpdatesViewModel.KeyOf(update) };
        if (update.PageUrl is { Length: > 0 } url) yield return _shell.Web("web", ButtonNames.WebPage, url);
        if (update.InstallFolder is { Length: > 0 } folder) yield return _shell.Folder("folder", ButtonNames.OpenInstallFolder, folder);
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

    private Page NewsPage(string key)
    {
        if (_updates.Find(key)?.Update is not { } update) return PageParts.Gone("Nothing waits any more", "The last look found no newer version for this app.");
        var news = _updates.NewsAbout(update);
        List<Group> groups = [];
        if (news?.Text is { } text) groups.Add(new Group("From its maker", text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select((line, i) => new TextRow($"{i}", line))) { Most = 12 });
        if (news?.Page is { } page) groups.Add(new Group(string.Empty, [_shell.Web("page", ButtonNames.OpenMakersPage, page)]));
        return new Page
        {
            Kind = PageKind.Hub, Title = $"New in {update.Name} {update.AvailableVersion}", Groups = groups,
            Lead = news switch
            {
                null => "Asking for the notes…",
                { Problem: { } problem } => problem,
                { Text: null, Page: null } => "Its maker wrote nothing about this version.",
                { Text: null } => "Its maker describes this version on a web page.",
                _ => string.Empty
            },
            Buttons = news?.Problem is null ? [] : [new PageButton(ButtonNames.TryAgain, () => _updates.AskAgain(update), ButtonRole.Second)]
        };
    }

    private Page ResultPage(string number)
    {
        if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var index) || index >= _updates.LastResults.Count) return PageParts.Gone("Not here any more", "Newer updates have taken its place.");
        var result = _updates.LastResults[index];
        var key = $"{result.Source}:{result.Id}";
        var canRetry = result.Outcome != "Succeeded" && _updates.Find(key) is not null;
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(result.Name, result.Id), Title = result.Name, Lead = InShort(result).Text,
            Buttons = _shell.Buttons(canRetry ? new PageButton(ButtonNames.TryAgain, () => _updates.TryAgainAsync(key)) : null),
            Groups = result.Details.Length == 0 ? [] : [new Group("What happened", [new TextRow("details", result.Details)])]
        };
    }

    private Page CrashPage(string number)
    {
        if (!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out var index) || index >= Crashing.Count) return PageParts.Gone("No longer crashes", "The last scan found no more crashes of this app.");
        var app = Crashing[index];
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
                    PageParts.Fact("Version before", app.PreviousVersion), PageParts.Fact("Version now", app.NewVersion), PageParts.Fact("Comes from", app.Source)
                ]) { Footer = "It did not crash once in the two weeks before. A newer version may solve it too." }
            ]
        };
    }

    private Page HistoryPage() => new()
    {
        Kind = PageKind.Hub, Title = TabNames.InstalledLately,
        Lead = _updates.History.Count == 0 ? "LocalGuard has not updated anything yet." : "Choose an app to go back to its old version.",
        Groups = [.. _updates.History.GroupBy(r => r.TimestampUtc.ToLocalTime().Date).Select(day => new Group(day.Key.ToString("MMMM d", CultureInfo.InvariantCulture), day.Select(HistoryRow)) { Most = 6 })]
    };

    private Row HistoryRow(PackageRollbackRecord record) => new($"{record.Id}", record.PackageName)
    {
        Picture = _pictures.For(record.PackageName, record.PackageId), Path = Back + record.Id,
        Value = record.RolledBack ? $"Back at {record.PreviousVersion}" : record.NewVersion, Tone = record.RolledBack ? Tone.Wait : Tone.Quiet
    };

    private Page BackPage(string id)
    {
        if (_updates.History.FirstOrDefault(r => $"{r.Id}" == id) is not { } record) return PageParts.Gone("Not here any more", "Only the last 30 updates are kept.");
        List<Group> groups =
        [
            new Group(string.Empty,
            [
                PageParts.Fact("Before", record.PreviousVersion.Length > 0 ? record.PreviousVersion : "Unknown"), PageParts.Fact("After", record.NewVersion),
                PageParts.Fact("Updated", Details.When(record.TimestampUtc)), PageParts.Fact("Comes from", record.Source), PageParts.Fact("Name at its source", record.PackageId)
            ])
        ];
        if (record.Notes.Length > 0) groups.Add(new Group("Notes", [new TextRow("notes", record.Notes)]));
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(record.PackageName, record.PackageId), Title = record.PackageName, Groups = groups,
            Lead = record.RolledBack ? $"Version {record.PreviousVersion} was put back." : record.CanRollbackNow ? "The old version misses the security fixes of the new one." : "Its old version is not known, so it cannot come back.",
            Buttons = _shell.Buttons(record.CanRollbackNow ? new PageButton(ButtonNames.GoBack, () => _updates.GoBackAsync(record)) : null)
        };
    }
}
