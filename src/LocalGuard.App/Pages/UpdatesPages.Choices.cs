using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>What needs the person, the planned runs and everything that can be chosen about updates.</summary>
public sealed partial class UpdatesPages
{
    private const string EveryDay = "Every day";
    private static readonly DayOfWeek[] Days = [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday];

    private List<MaintenancePlanItem> Stuck() => [.. _updates.Plan.Items.Where(i => i.Disposition is PlanItemDisposition.KeepsFailing or PlanItemDisposition.NeedsFreshInstall)];

    // Apps that a maker's update is known for are listed there and not twice
    private List<UncoveredApp> Unwatched() => [.. (_updates.Scan?.Updates.Uncovered ?? []).Where(a => !_updates.Scan!.Updates.FromMakers.Exists(m => m.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase))).OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)];

    private int NeedsYouCount => Stuck().Count + (_updates.Scan?.Updates.FromMakers.Count ?? 0) + Unwatched().Count(a => a.Reason == UncoveredReason.NewerExists);

    private Page NeedYou()
    {
        var (stuck, unwatched) = (Stuck(), Unwatched());
        List<Group> groups = [];
        groups.AddGroup("From their makers", (_updates.Scan?.Updates.FromMakers ?? []).OrderBy(m => m.Name, StringComparer.CurrentCultureIgnoreCase).Select(m => new Row($"maker.{m.Name}", m.Name)
        {
            Picture = _pictures.For(m.Name, null), Value = m.NewVersion, Path = Maker + m.Name, Button = _shell.RowButton(ButtonNames.UpdateFromMaker, () => _updates.UpdateFromMakerAsync(m))
        }), Tone.Wait, footer: "LocalGuard downloads the installer, checks its signature and opens it. Follow its window.");
        groups.AddGroup("Failed", stuck.Where(i => i.Disposition == PlanItemDisposition.KeepsFailing).Select(i => HeldRow(i, ButtonNames.TryAgain)), Tone.Wait);
        groups.AddGroup("Uninstall and install again", stuck.Where(i => i.Disposition == PlanItemDisposition.NeedsFreshInstall).Select(HeldRow), Tone.Wait);
        var byHand = unwatched.Where(a => a.Reason == UncoveredReason.NewerExists).ToList();
        groups.AddGroup("Update them yourself", byHand.Select(a => new Row(a.Name + a.Version, a.Name) { Picture = _pictures.For(a.Name, null), Value = $"{a.Version} → {a.OfferedVersion}" }), Tone.Wait, 6,
            "Open the app and look for updates in its menu, often under Help. Or get the new version from its maker's own web page.");
        groups.AddGroup("Up to date, but not updated by LocalGuard", unwatched.Where(a => a.Reason == UncoveredReason.UpToDate).Select(ExplainedRow), most: 3);
        groups.AddGroup("Not watched", unwatched.Where(a => a.Reason is not (UncoveredReason.UpToDate or UncoveredReason.NewerExists)).Select(ExplainedRow), most: 3,
            footer: "No source knows them for certain. Look for updates inside these apps now and then.");

        return new Page
        {
            Kind = PageKind.Hub, Title = NeedsYouCount == 0 ? "Nothing needs you" : $"{PageParts.Count(NeedsYouCount, "update needs you", "updates need you")}",
            Lead = _shell.Lead(NeedsYouCount == 0 ? string.Empty : "LocalGuard cannot install these alone."), Groups = groups, Buttons = _shell.Work() is null ? [] : _shell.Buttons()
        };
    }

    private Page MakerPage(string name)
    {
        if (_updates.Scan?.Updates.FromMakers.Find(m => m.Name == name) is not { } update) return PageParts.Gone("Nothing waits any more", "The last look found no newer version for this app.");
        return new Page
        {
            Kind = PageKind.One, Picture = _pictures.For(name, null), Title = name, Lead = "Its maker offers a newer version. No package manager here has it yet.",
            Buttons = _shell.Buttons(new PageButton(ButtonNames.UpdateFromMaker, () => _updates.UpdateFromMakerAsync(update))),
            Groups =
            [
                new Group(string.Empty,
                [
                    PageParts.Fact("Installed", update.InstalledVersion), PageParts.Fact("New", update.NewVersion), PageParts.Fact("Maker", update.Publisher), PageParts.Fact("Comes from", update.Server),
                    PageParts.Fact("Known since", update.FirstSeen.ToString("MMMM d, yyyy", CultureInfo.InvariantCulture))
                ]) { Footer = "LocalGuard checks the signature of the installer and opens it. Follow its window." },
                new Group(string.Empty, [_shell.Web("page", ButtonNames.OpenMakersPage, update.Page)])
            ]
        };
    }

    private Row HeldRow(MaintenancePlanItem item, string button)
    {
        var key = UpdatesViewModel.KeyOf(item.Update);
        return new Row(key, item.Update.Name)
        {
            Picture = PictureOf(item.Update), Value = item.Update.AvailableVersion, Path = One + key, Busy = _updates.Doing.GetValueOrDefault(key, string.Empty),
            Button = _shell.RowButton(button, () => _updates.TryAgainAsync(key))
        };
    }

    private static TextRow ExplainedRow(UncoveredApp app) => new(app.Name + app.Version, $"{app.Name} {app.Version}{(app.Publisher.Length > 0 ? $", by {app.Publisher}" : string.Empty)}. {app.Explain()}");

    private Page Automatic()
    {
        List<Group> groups = [];
        groups.Add(new Group("Scan", RunRows(false, _schedule.Scan)) { Footer = "A scan looks and saves a report. It installs nothing." });
        groups.Add(new Group("Update", RunRows(true, _schedule.Update)) { Footer = "Updates follow your rules and wait while the PC runs on battery." });
        groups.Add(new Group(string.Empty, [new Row("options", TabNames.UpdateOptions) { Path = "updates/options" }]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Time, Groups = groups,
            Title = !_schedule.IsKnown ? "Unknown" : _schedule.SavedUpdate is not null ? "LocalGuard updates by itself" : _schedule.SavedScan is not null ? "LocalGuard scans by itself" : "Nothing runs by itself",
            Lead = _shell.Lead(!_schedule.IsKnown ? "Windows did not say what is planned. Saving works all the same."
                : string.Join(" ", new[] { _schedule.SavedScan, _schedule.SavedUpdate }.OfType<PlannedRun>().Select(r => $"{r.Describe()}."))),
            Buttons = _shell.Buttons(_schedule.HasChanges ? new PageButton(ButtonNames.SavePlan, _schedule.SaveAsync) : null)
        };
    }

    private IEnumerable<Row> RunRows(bool installs, PlannedRun? run)
    {
        yield return new SwitchRow("on", installs ? SettingNames.UpdateByItself : SettingNames.ScanByItself, run is not null, on => _schedule.Want(installs, on));
        if (run is null) yield break;
        yield return new ChoiceRow("day", SettingNames.PlannedDay, [EveryDay, .. Days.Select(d => d.ToString())], run.Day?.ToString() ?? EveryDay,
            day => _schedule.Plan(run with { Day = day == EveryDay ? null : Enum.Parse<DayOfWeek>(day) }));
        var hours = Enumerable.Range(0, 24).Select(h => string.Create(CultureInfo.InvariantCulture, $"{h:00}:00")).Append(run.Time).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        yield return new ChoiceRow("time", SettingNames.PlannedTime, hours, run.Time, time => _schedule.Plan(run with { Time = time }));
    }

    private Page Options() => new()
    {
        Kind = PageKind.Hub, Title = TabNames.UpdateOptions,
        Groups =
        [
            new Group("Every update",
            [
                new SwitchRow("restore", SettingNames.RestorePointFirst, _updates.RestorePointFirst, on => _updates.RestorePointFirst = on),
                new SwitchRow("close", SettingNames.CloseOpenApps, _updates.CloseOpenApps, on => _updates.CloseOpenApps = on),
                new SwitchRow("back", SettingNames.GoBackWhenBroken, _updates.GoBackWhenBroken, on => _updates.GoBackWhenBroken = on),
                new SwitchRow("test", SettingNames.OpenToTest, _updates.OpenToTest, on => _updates.OpenToTest = on),
                new SwitchRow("clean", SettingNames.CleanAfterUpdates, _updates.CleanUpAfterwards, on => _updates.CleanUpAfterwards = on)
            ]) { Footer = "Apps are asked to close like with the X. LocalGuard never closes one by force." },
            new Group("Planned scans and updates",
            [
                new SwitchRow("online", SettingNames.ScheduleOnline, _schedule.LooksOnline, on => _schedule.LooksOnline = on),
                new SwitchRow("tell", SettingNames.ScheduleAlert, _schedule.Tells, on => _schedule.Tells = on),
                new SwitchRow("limited", SettingNames.MeteredInternet, _schedule.UsesLimitedInternet, on => _schedule.UsesLimitedInternet = on),
                new Row("message", "Test message") { Button = new RowButton(ButtonNames.TestAlert, _schedule.SendTestMessageAsync) }
            ]),
            new Group(string.Empty, [new Row("sources", TabNames.UpdateSources) { Value = _updates.SourcesLeftOut.Count == 0 ? "All" : $"All but {_updates.SourcesLeftOut.Count}", Path = "updates/sources" }])
        ]
    };

    private Page Sources()
    {
        var asked = _updates.Scan?.Coverage.Checks.Where(c => c.IsAnswered || c.IsGap).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
        var leftOut = _updates.SourcesLeftOut;
        var here = _sources.Where(s => asked.Contains(ScanCheckCatalog.UpdatePrefix + s.Id)).ToList();
        List<Group> groups = [];
        groups.AddGroup("On this PC", here.Select(SwitchOf), most: 10);
        groups.AddGroup(here.Count > 0 ? "Not found here" : string.Empty, _sources.Except(here).Select(SwitchOf), most: here.Count > 0 ? 3 : 0);
        return new Page { Kind = PageKind.Hub, Title = TabNames.UpdateSources, Lead = "Updates come only from the ones that are on.", Groups = groups };

        SwitchRow SwitchOf(UpdateSource source) => new(source.Id, source.Name, !leftOut.Contains(source.Id, StringComparer.OrdinalIgnoreCase), on => _updates.UseSource(source.Id, on));
    }

    private Page RulesPage()
    {
        List<Group> groups = [];
        groups.AddGroup(string.Empty, _updates.Rules.Select((rule, i) => new Row($"{i}", NameOf(rule))
        {
            Picture = _pictures.For(NameOf(rule), rule.Id),
            Value = rule.Rule switch { UpdateRule.Never => "Never", UpdateRule.StayAtVersion => $"Stays at {rule.Version}", _ => $"Skips {rule.Version}" },
            Button = _shell.RowButton(ButtonNames.AllowUpdates, () =>
            {
                _updates.SetRule(rule.Source, rule.Id, UpdateRule.AsUsual, string.Empty, null);
                return Task.CompletedTask;
            })
        }), footer: "Apps that stay at a version or never update get no security fixes either.");
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.List, Groups = groups, Lead = _updates.Rules.Count == 0 ? "Every app gets its updates." : "They get fewer updates, or none.",
            Title = _updates.Rules.Count == 0 ? "No app has a rule" : PageParts.Count(_updates.Rules.Count, "app has a rule", "apps have a rule"),
            Buttons = [new PageButton(ButtonNames.AddRule, () => _shell.OpenPage(AppGuide.PathTo("PinVersion")), ButtonRole.Second)]
        };
    }

    private string NameOf(AppRule rule) =>
        _updates.Scan?.SoftwareInventory.Applications.Find(a => (a.PackageId ?? a.Name).Equals(rule.Id, StringComparison.OrdinalIgnoreCase))?.Name ?? rule.Id;
}
