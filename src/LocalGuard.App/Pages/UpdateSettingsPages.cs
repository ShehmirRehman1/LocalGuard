using System.Globalization;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>Everything a person can choose about updates. It is only in the settings, and each of its rows unfolds there.</summary>
public sealed class UpdateSettingsPages
{
    private const string EveryDay = "Every day";
    private static readonly DayOfWeek[] Days = [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday];

    private readonly UpdatesViewModel _updates;
    private readonly ScheduleViewModel _schedule;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly IReadOnlyList<UpdateSource> _sources;

    public UpdateSettingsPages(UpdatesViewModel updates, ScheduleViewModel schedule, AppPictures pictures, Shell shell, IReadOnlyList<UpdateSource> sources)
    {
        (_updates, _schedule, _pictures, _shell, _sources) = (updates, schedule, pictures, shell, sources);
        updates.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
        schedule.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        "settings/auto" => Automatic(),
        "settings/each" => EveryUpdate(),
        "settings/sources" => Sources(),
        "settings/rules" => RulesPage(),
        _ => null
    };

    /// <summary>What they lead to. A row that would open an empty list is not there.</summary>
    public IEnumerable<Row> Rows()
    {
        yield return new Row("auto", TabNames.Automatic)
        {
            Value = !_schedule.IsKnown ? "Unknown" : _schedule.SavedUpdate is not null ? "On" : _schedule.SavedScan is not null ? "Only scans" : "Off", Path = "settings/auto"
        };
        yield return new Row("each", TabNames.EveryUpdate) { Path = "settings/each" };
        yield return new Row("sources", TabNames.UpdateSources) { Value = _updates.SourcesLeftOut.Count == 0 ? "All" : $"All but {_updates.SourcesLeftOut.Count}", Path = "settings/sources" };
        if (_updates.Rules.Count > 0) yield return new Row("rules", TabNames.Rules) { Value = $"{_updates.Rules.Count}", Path = "settings/rules" };
    }

    internal static SwitchRow CloseAppsSwitch(UpdatesViewModel updates) => new("close", SettingNames.CloseOpenApps, updates.CloseOpenApps, on => updates.CloseOpenApps = on);

    private Page Automatic()
    {
        List<Group> groups = [];
        groups.Add(new Group("Scan", RunRows(false, _schedule.Scan)));
        groups.Add(new Group("Update", RunRows(true, _schedule.Update)));
        groups.Add(new Group("These runs",
        [
            new SwitchRow("online", SettingNames.ScheduleOnline, _schedule.LooksOnline, on => _schedule.LooksOnline = on),
            new SwitchRow("tell", SettingNames.ScheduleAlert, _schedule.Tells, on => _schedule.Tells = on),
            new SwitchRow("limited", SettingNames.MeteredInternet, _schedule.UsesLimitedInternet, on => _schedule.UsesLimitedInternet = on),
            new Row("message", "Test message") { Button = new RowButton(ButtonNames.TestAlert, _schedule.SendTestMessageAsync) }
        ]));
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Time, Groups = groups,
            Title = !_schedule.IsKnown ? "Unknown" : _schedule.SavedUpdate is not null ? "LocalGuard updates by itself" : _schedule.SavedScan is not null ? "LocalGuard scans by itself" : "Nothing runs by itself",
            Lead = !_schedule.IsKnown ? "Windows did not say what is planned."
                : string.Join(" ", new[] { _schedule.SavedScan, _schedule.SavedUpdate }.OfType<PlannedRun>().Select(r => $"{r.Describe()}.")),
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

    private Page EveryUpdate() => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Update, Title = TabNames.EveryUpdate,
        Groups =
        [
            new Group(string.Empty,
            [
                new SwitchRow("restore", SettingNames.RestorePointFirst, _updates.RestorePointFirst, on => _updates.RestorePointFirst = on),
                CloseAppsSwitch(_updates),
                new SwitchRow("back", SettingNames.GoBackWhenBroken, _updates.GoBackWhenBroken, on => _updates.GoBackWhenBroken = on),
                new SwitchRow("test", SettingNames.OpenToTest, _updates.OpenToTest, on => _updates.OpenToTest = on),
                new SwitchRow("clean", SettingNames.CleanAfterUpdates, _updates.CleanUpAfterwards, on => _updates.CleanUpAfterwards = on)
            ])
        ]
    };

    private Page Sources()
    {
        var asked = _updates.Scan?.Coverage.Checks.Where(c => c.IsAnswered || c.IsGap).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
        var leftOut = _updates.SourcesLeftOut;
        var here = _sources.Where(s => asked.Contains(ScanCheckCatalog.UpdatePrefix + s.Id)).ToList();
        List<Group> groups = [];
        groups.AddGroup("On this PC", here.Select(SwitchOf));
        groups.AddGroup(here.Count > 0 ? "Not found here" : string.Empty, _sources.Except(here).Select(SwitchOf));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Archive, Title = TabNames.UpdateSources, Groups = groups };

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
        }));
        return new Page { Kind = PageKind.One, Icon = PageIcon.List, Groups = groups, Title = _updates.Rules.Count == 0 ? "No app has a rule" : Words.Count(_updates.Rules.Count, "app has a rule", "apps have a rule") };
    }

    private string NameOf(AppRule rule) =>
        _updates.Scan?.SoftwareInventory.Applications.Find(a => (a.PackageId ?? a.Name).Equals(rule.Id, StringComparison.OrdinalIgnoreCase))?.Name ?? rule.Id;
}

/// <summary>A package manager that can say what is newer.</summary>
public sealed record UpdateSource(string Id, string Name);
