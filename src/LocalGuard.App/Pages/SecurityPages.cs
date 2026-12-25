using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;

namespace LocalGuard.App.Pages;

/// <summary>Security: protection of Windows, known holes and what starts by itself.</summary>
public sealed partial class SecurityPages : IPageSource
{
    public const string Root = "security";
    private const string Check = "security/check/";
    private const string Extra = "security/extra/";
    private const string Rule = "security/rule/";
    private const string Hole = "security/hole/";
    private const string Closed = "security/closed/";
    private const string StartApp = "security/start/app/";
    private const string StartMaker = "security/start/by/";
    private const string Service = "security/start/service/";
    private const string PlannedTask = "security/start/task/";
    private const string AddOn = "security/addon/";
    private const string NotKnown = "Unknown";

    private readonly SecurityViewModel _security;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly Func<string, IReadOnlyList<Group>> _problems;
    private readonly Func<IReadOnlyList<PendingUpdateItem>, Task> _update;
    private readonly SearchField _startSearch;
    private readonly SearchField _driverSearch;

    /// <param name="problems">The open problems of a part of the app, as on Home.</param>
    /// <param name="update">Installs updates, after a question.</param>
    public SecurityPages(SecurityViewModel security, AppPictures pictures, Shell shell, Func<string, IReadOnlyList<Group>> problems, Func<IReadOnlyList<PendingUpdateItem>, Task> update)
    {
        (_security, _pictures, _shell, _problems, _update) = (security, pictures, shell, problems, update);
        _startSearch = new SearchField("Search what starts", Tell);
        _driverSearch = new SearchField("Search driver files", Tell);
        security.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    private SecurityPosture Now => _security.Posture;

    private List<(string Key, AsrRuleStatus Item)> AttackRules => Now.AsrRules.Keyed(r => r.RuleId);
    private List<(string Key, VulnerabilityAdvisoryMatch Item)> OpenHoles => Now.AdvisoryMatches.Keyed(h => $"{h.ProductName}|{h.InstalledVersion}");
    private List<(string Key, ClosedHoleGroup Item)> GoneHoles => Now.ClosedHoles.Keyed(h => $"{h.ProductName}|{h.FromVersion}|{h.ClosedUtc.UtcTicks}");
    private List<(string Key, StartupEntry Item)> StartApps => Now.StartupEntries.Keyed(a => $"{a.Name}|{a.Location}");
    private List<(string Key, ServiceSecurityEntry Item)> Services => Now.ThirdPartyServices.Keyed(s => s.ServiceName);
    private List<(string Key, ScheduledTaskEntry Item)> Tasks => Now.ScheduledTasks.Keyed(t => t.Path);
    private List<(string Key, BrowserExtension Item)> BrowserAddOns => Now.BrowserExtensions.Keyed(e => $"{e.Browser}|{e.Profile}|{e.Id}");
    private List<(string Key, KernelDriverFile Item)> AllDriverFiles => Now.KernelDrivers.Keyed(d => d.Path);

    public IEnumerable<Thing> Things => Now.Checks.Select(c => new Thing(c.Title, ScreenNames.Security, Check + c.Id, PageIcon.Shield))
        .Concat(ProtectionCatalog.All.Where(p => p.IsExtra).Select(p => new Thing(p.Title, TabNames.ExtraProtection, Extra + p.Id, PageIcon.Protected)));

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "security/antivirus" => Antivirus(),
        "security/windows" => WindowsProtection(),
        "security/extra" => ExtraProtection(),
        "security/holes" => Holes(),
        "security/unchecked" => Unchecked(),
        "security/closed" => ClosedHoles(),
        "security/start" => Starts(),
        "security/addons" => AddOns(),
        "security/drivers" => DriverFiles(),
        _ when After(path, Check) is { } id => CheckPage(id),
        _ when After(path, Extra) is { } id => ExtraPage(id),
        _ when After(path, Rule) is { } n => AttackRules.PageOf(n, RulePage),
        _ when After(path, Hole) is { } n => OpenHoles.PageOf(n, HolePage),
        _ when After(path, Closed) is { } n => GoneHoles.PageOf(n, ClosedPage),
        _ when After(path, StartMaker) is { } maker => StartMakerPage(maker),
        _ when After(path, StartApp) is { } n => StartApps.PageOf(n, StartAppPage),
        _ when After(path, Service) is { } n => Services.PageOf(n, ServicePage),
        _ when After(path, PlannedTask) is { } n => Tasks.PageOf(n, TaskPage),
        _ when After(path, AddOn) is { } n => BrowserAddOns.PageOf(n, AddOnPage),
        _ => null
    };

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private static string? After(string path, string start) => path.StartsWith(start, StringComparison.Ordinal) ? path[start.Length..] : null;

    private string Counted(string fact, int count, string none) => count > 0 ? $"{count}" : _security.Scan!.Coverage.WhyUnknown(fact) is null ? none : NotKnown;

    private List<SecurityCheckResult> AntivirusChecks() => Now.Checks.FindAll(FindingPlaces.IsAboutAntivirus);

    private List<SecurityCheckResult> WindowsChecks() => Now.Checks.FindAll(c => !FindingPlaces.IsAboutAntivirus(c));

    private Page Hub()
    {
        if (_security.Scan is not { } scan) return new Page { Kind = PageKind.Hub, Title = ScreenNames.Security, Lead = "Not looked yet.", Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Scan)) };

        List<Group> groups = [.. _problems(ScreenNames.Security)];
        var problems = groups.Sum(g => g.Count);
        var unknown = Now.Checks.Count(c => c.Status == HealthStatus.Unknown);
        groups.Add(new Group("Protection",
        [
            new Row("antivirus", TabNames.Antivirus) { Icon = PageIcon.Shield, Value = StateOf(AntivirusChecks()), Tone = ToneOf(AntivirusChecks()), Path = "security/antivirus" },
            new Row("windows", TabNames.WindowsProtection) { Icon = PageIcon.Windows, Value = StateOf(WindowsChecks()), Tone = ToneOf(WindowsChecks()), Path = "security/windows" },
            new Row("extra", TabNames.ExtraProtection) { Icon = PageIcon.Permission, Value = Now.ExtraProtections.Count > 0 ? $"{Now.ExtraProtections.Count(e => e.IsOn == true)} of {Now.ExtraProtections.Count} on" : NotKnown, Path = "security/extra" },
            new Row("holes", TabNames.KnownHoles) { Icon = PageIcon.Danger, Value = HolesInShort(), Tone = Now.AdvisoryMatches.Exists(h => TodoList.UrgencyOf(h) == TodoUrgency.FixNow) ? Tone.Bad : Now.AdvisoryMatches.Count > 0 ? Tone.Wait : Tone.Quiet, Path = "security/holes" }
        ]));
        groups.Add(new Group("Access",
        [
            new Row("start", TabNames.StartsWithWindows) { Icon = PageIcon.Startup, Value = Counted("SecurityPosture.StartupEntries", StartingCount(), "Nothing"), Path = "security/start" },
            new Row("addons", TabNames.BrowserAddOns) { Icon = PageIcon.Web, Value = Counted("SecurityPosture.BrowserExtensions", Now.BrowserExtensions.Count, "None"), Path = "security/addons" },
            new Row("drivers", TabNames.DriverFiles) { Icon = PageIcon.Chip, Value = Counted("SecurityPosture.KernelDrivers", Now.KernelDrivers.Count, "None"), Path = "security/drivers" }
        ]));
        return new Page
        {
            Kind = PageKind.Hub, Title = ScreenNames.Security, Groups = groups,
            Lead = problems > 0 ? $"{Words.Count(problems, "thing")} to look at." : unknown > 0 || scan.Coverage.Checks.Count == 0 ? "Not everything could be checked." : string.Empty,
            Buttons = _shell.Buttons(unknown > 0 ? new PageButton(ButtonNames.ProbeFirmware, _security.CheckAsAdministratorAsync, ButtonRole.Second) : null)
        };
    }

    /// <summary>Never "on" while something is unknown.</summary>
    private static string StateOf(List<SecurityCheckResult> checks)
    {
        var bad = checks.Count(c => c.Status is HealthStatus.Critical or HealthStatus.AttentionRequired);
        var unknown = checks.Count(c => c.Status == HealthStatus.Unknown);
        return checks.Count == 0 ? NotKnown : bad > 0 ? $"{bad} to look at" : unknown > 0 ? $"{unknown} not known" : "On";
    }

    private static Tone ToneOf(List<SecurityCheckResult> checks) => checks.Exists(c => c.Status == HealthStatus.Critical) ? Tone.Bad : checks.Exists(c => c.Status == HealthStatus.AttentionRequired) ? Tone.Wait : Tone.Quiet;

    // ---- checks

    private Page Antivirus()
    {
        var checks = AntivirusChecks();
        var main = checks.Find(c => c.Id is "defender.realtime" or "av.registered" or "av.unknown");
        List<Group> groups = [];
        groups.AddGroup(string.Empty, checks.Where(c => c != main).Select(CheckRow));
        groups.Add(new Group(string.Empty, [new Row("list", "List of known malware") { Value = _security.LastDefenderUpdate is { Succeeded: true } run ? $"Updated here {PageParts.Ago(run.When).ToLowerInvariant()}" : string.Empty, Button = _shell.RowButton(ButtonNames.UpdateDefender, _security.UpdateDefenderAsync) }]));
        if (_security.LastMalwareScan is { } last) groups.Add(new Group("Last scan from here", [PageParts.Fact("When", Converters.Details.When(last.When)), new TextRow("said", last.Summary.Length > 0 ? last.Summary : last.Succeeded ? "It finished." : "It did not finish.")]) { Sign = last.Succeeded ? Tone.Good : Tone.Wait });
        if (main is { TechnicalDetails.Length: > 0 }) groups.AddTechnical(_shell, [new TextRow("details", main.TechnicalDetails)]);
        return new Page
        {
            Kind = PageKind.One, Icon = main?.Status == HealthStatus.Healthy ? PageIcon.Protected : PageIcon.Shield, Groups = groups,
            Title = main?.Status switch { HealthStatus.Healthy => "An antivirus is on", HealthStatus.Critical => "No antivirus is on", HealthStatus.AttentionRequired => "The antivirus needs you", _ => TabNames.Antivirus },
            Lead = main?.PlainSummary ?? "Not looked yet.",
            Buttons = _shell.Buttons(new PageButton(ButtonNames.MalwareScan, _security.ScanForMalwareAsync))
        };
    }

    private Page WindowsProtection()
    {
        var checks = WindowsChecks();
        List<Group> groups = [];
        groups.AddGroup("Needs a look", checks.Where(c => c.Status is HealthStatus.Critical or HealthStatus.AttentionRequired).OrderByDescending(c => c.Status == HealthStatus.Critical).Select(WithoutState), Tone.Wait);
        groups.AddGroup("Not known", checks.Where(c => c.Status == HealthStatus.Unknown).Select(WithoutState), Tone.Unknown);
        var fine = checks.Where(c => c.Status == HealthStatus.Healthy).ToLookup(c => SwitchOf(c) is not null);
        groups.AddGroup("Turned on by LocalGuard", fine[true].Select(WithoutState), Tone.Good);
        groups.AddGroup("Fine", fine[false].Select(WithoutState), Tone.Good);
        var isUnknown = checks.Exists(c => c.Status == HealthStatus.Unknown);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", "Not looked yet.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.WindowsProtection, Groups = groups, Lead = $"{checks.Count(c => c.Status == HealthStatus.Healthy)} of {checks.Count} settings are safe.",
            Buttons = _shell.Buttons(isUnknown ? new PageButton(ButtonNames.ProbeFirmware, _security.CheckAsAdministratorAsync, ButtonRole.Second) : null)
        };
    }

    private Row CheckRow(SecurityCheckResult check) => RowOf(check, check.Status switch { HealthStatus.Healthy => "Safe", HealthStatus.Unknown => NotKnown, HealthStatus.Critical => "Not safe", _ => "Could be safer" });

    /// <summary>For a list whose heading says the state of all its rows.</summary>
    private Row WithoutState(SecurityCheckResult check) => RowOf(check, check.Status == HealthStatus.Critical ? "Not safe" : string.Empty);

    private Row RowOf(SecurityCheckResult check, string state) => SwitchOf(check) is { } turn
        ? new Row(check.Id, check.Title) { Switch = turn, Note = check.PlainSummary }
        : new Row(check.Id, check.Title)
        {
            Value = state, Tone = PageParts.ToneOf(check.Status), Note = (state.Length > 0 || check.Status == HealthStatus.Healthy) && HasMore(check) ? string.Empty : check.PlainSummary, Path = HasMore(check) ? Check + check.Id : null,
            Button = check.SuggestedBrokerAction is { } action ? _shell.RowButton(VerbOf(action), () => _security.FixAsync(check)) : null
        };

    /// <summary>Whether its page says more than the one sentence that is on the row.</summary>
    private bool HasMore(SecurityCheckResult check) =>
        (check.SuggestedBrokerAction is null && (check.RecommendedActionText is { Length: > 0 } || (check.Status is HealthStatus.Critical or HealthStatus.AttentionRequired && TodoList.HelpFor(check) is not null))) ||
        (_shell.ShowsTechnicalDetails() && check.TechnicalDetails.Length > 0);

    private static string VerbOf(BrokerActionId action) => action switch
    {
        BrokerActionId.DefenderUpdateSignatures => ButtonNames.UpdateDefender,
        BrokerActionId.DefenderQuickScan => ButtonNames.MalwareScan,
        _ => ButtonNames.TurnOn
    };

    private static bool IsOnOrOff(BrokerActionId action) => action is not (BrokerActionId.DefenderUpdateSignatures or BrokerActionId.DefenderQuickScan);

    /// <summary>Null for what LocalGuard cannot turn, such as a protection that somebody else turned on. The old file sharing is the only part that is safe when it is off.</summary>
    private RowSwitch? SwitchOf(SecurityCheckResult check) =>
        check.SuggestedBrokerAction is { } action ? IsOnOrOff(action) ? new RowSwitch(action == BrokerActionId.DisableSmbV1, () => _security.FixAsync(check)) : null
        : check.Status == HealthStatus.Healthy && _security.CanUndo(check.ProtectionId) ? new RowSwitch(true, () => _security.UndoAsync(check.ProtectionId!)) : null;

    private Page CheckPage(string id)
    {
        if (Now.Checks.Find(c => c.Id == id) is not { } check) return PageParts.Gone("It is no longer there");
        List<Group> groups = [];
        if (SwitchOf(check) is { } turn) groups.Add(new Group(string.Empty, [new Row("on", PageParts.TurnedOn) { Switch = turn }]));
        var help = check.SuggestedBrokerAction is null && check.Status is HealthStatus.Critical or HealthStatus.AttentionRequired ? TodoList.HelpFor(check) : null;
        if (help is not null) groups.Add(new Group("What to do", help.Steps.Select((step, i) => new TextRow($"{i}", step, help.Steps.Count > 1 ? i + 1 : null))));
        else if (check.SuggestedBrokerAction is null && check.RecommendedActionText is { Length: > 0 } advice) groups.Add(new Group("What to do", [new TextRow("do", advice)]));
        List<Row> technical = check.TechnicalDetails.Length > 0 ? [new TextRow("details", check.TechnicalDetails)] : [];
        if (id == "exploit.protection" && Now.ExploitProtectionSummary != check.PlainSummary) technical.Add(new TextRow("switches", Now.ExploitProtectionSummary)); // what the administrator check read
        groups.AddTechnical(_shell, technical);
        var isUnknown = check.Status == HealthStatus.Unknown;
        return new Page
        {
            Kind = PageKind.One, Icon = check.Status switch { HealthStatus.Healthy => PageIcon.Protected, HealthStatus.Critical => PageIcon.Danger, HealthStatus.AttentionRequired => PageIcon.Warning, _ => PageIcon.Look },
            Title = check.Title, Lead = check.PlainSummary, Groups = groups,
            Buttons = _shell.Buttons(
                check.SuggestedBrokerAction is { } action ? IsOnOrOff(action) ? null : new PageButton(VerbOf(action), () => _security.FixAsync(check)) : help is not null ? new PageButton(ButtonNames.OpenInWindows, () => _shell.OpenWindows(help.Page))
                : isUnknown ? new PageButton(ButtonNames.ProbeFirmware, _security.CheckAsAdministratorAsync) : null)
        };
    }

    // ---- extra protection

    private IEnumerable<(ExtraProtection State, ProtectionSetting Setting)> Extras() =>
        Now.ExtraProtections.Select(state => (state, ProtectionCatalog.Find(state.Id))).Where(e => e.Item2 is not null).Select(e => (e.state, e.Item2!));

    private Page ExtraProtection()
    {
        List<Group> groups = [];
        foreach (var topic in Extras().GroupBy(e => e.Setting.Topic, StringComparer.Ordinal)) groups.AddGroup(topic.Key, topic.Select(e => ExtraRow(e.State, e.Setting)));
        List<Row> rules = [.. AttackRules.Select(r => new Row(r.Key, r.Item.RuleName) { Value = ModeOf(r.Item), Path = Rule + r.Key })];
        if (rules.Count == 0) rules.Add(PageParts.Empty(_security.Scan, "SecurityPosture.AsrRules", "None is set."));
        rules.Add(new Row("audit", ButtonNames.EnableAuditRules) { Button = _shell.RowButton(ButtonNames.StartTool, _security.OnlyWriteDownAsync) });
        groups.Add(new Group("Attack rules of Defender", rules));
        return new Page { Kind = PageKind.Hub, Title = TabNames.ExtraProtection, Lead = $"{Extras().Count(e => e.State.IsOn == true)} of {Extras().Count()} are on.", Groups = groups, Buttons = _shell.Buttons() };
    }

    private Row ExtraRow(ExtraProtection state, ProtectionSetting setting) => ExtraSwitch(state) is { } turn
        ? new Row(state.Id, setting.Title) { Switch = turn, Note = setting.WhatChanges }
        : new Row(state.Id, setting.Title) { Path = Extra + state.Id, Value = state.IsOn is null ? NotKnown : "On" };

    /// <summary>Null when it is not known, or when it was not LocalGuard that turned it on and the old value is not known.</summary>
    private RowSwitch? ExtraSwitch(ExtraProtection state) =>
        state.IsOn == false ? new RowSwitch(false, () => _security.TurnOnAsync(state.Id, state.CurrentValue))
        : state.IsOn == true && _security.CanUndo(state.Id) ? new RowSwitch(true, () => _security.UndoAsync(state.Id)) : null;

    private Page ExtraPage(string id)
    {
        if (Extras().FirstOrDefault(e => e.State.Id == id) is not { Setting: not null } extra) return PageParts.Gone("It is no longer there");
        var (state, setting) = extra;
        return new Page
        {
            Kind = PageKind.One, Icon = state.IsOn == true ? PageIcon.Protected : PageIcon.Shield, Title = setting.Title,
            Lead = state.IsOn is null ? "Microsoft Defender did not answer, so this could not be checked." : string.Empty,
            Groups =
            [
                new Group(string.Empty, [ExtraSwitch(state) is { } turn ? new Row("on", PageParts.TurnedOn) { Switch = turn } : PageParts.Fact(PageParts.TurnedOn, state.IsOn is null ? NotKnown : "Yes, not by LocalGuard", state.IsOn is null ? Tone.Quiet : Tone.Good)]),
                new Group("What it does", [new TextRow("does", setting.WhatChanges)]), new Group("What may stop working", [new TextRow("may", setting.MayBreak)])
            ]
        };
    }

    private static string ModeOf(AsrRuleStatus rule) => rule.Mode switch { "Block" => "Blocks", "Audit" => "Only writes down", "Warn" => "Warns", _ => rule.Mode };

    private static Page RulePage(AsrRuleStatus rule) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Shield, Title = rule.RuleName,
        Groups = [new Group(string.Empty, [PageParts.Fact("Now", ModeOf(rule))]), new Group("Number at Microsoft", [new TextRow("id", rule.RuleId)])]
    };
}
