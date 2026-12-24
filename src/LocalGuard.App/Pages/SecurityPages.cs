using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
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
    private const string Service = "security/start/service/";
    private const string PlannedTask = "security/start/task/";
    private const string Port = "security/port/";
    private const string AddOn = "security/addon/";
    private const string DriverFile = "security/driver/";
    private const string NotKnown = "Unknown";

    private readonly SecurityViewModel _security;
    private readonly AppPictures _pictures;
    private readonly Shell _shell;
    private readonly Func<string, IEnumerable<Row>> _problems;
    private readonly Func<IReadOnlyList<PendingUpdateItem>, Task> _update;
    private readonly SearchField _startSearch;
    private readonly SearchField _driverSearch;

    /// <param name="problems">The open problems of a part of the app, as on Home.</param>
    /// <param name="update">Installs updates, after a question.</param>
    public SecurityPages(SecurityViewModel security, AppPictures pictures, Shell shell, Func<string, IEnumerable<Row>> problems, Func<IReadOnlyList<PendingUpdateItem>, Task> update)
    {
        (_security, _pictures, _shell, _problems, _update) = (security, pictures, shell, problems, update);
        _startSearch = new SearchField("Search what starts", Tell);
        _driverSearch = new SearchField("Search driver files", Tell);
        security.Changed += (_, _) => Tell();
    }

    public event EventHandler? Changed;

    private SecurityPosture Now => _security.Posture;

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
        "security/network" => Network(),
        "security/addons" => AddOns(),
        "security/drivers" => DriverFiles(),
        _ when After(path, Check) is { } id => CheckPage(id),
        _ when After(path, Extra) is { } id => ExtraPage(id),
        _ when After(path, Rule) is { } n => At(Now.AsrRules, n, RulePage),
        _ when After(path, Hole) is { } n => At(Now.AdvisoryMatches, n, HolePage),
        _ when After(path, Closed) is { } n => At(Now.ClosedHoles, n, ClosedPage),
        _ when After(path, StartApp) is { } n => At(Now.StartupEntries, n, StartAppPage),
        _ when After(path, Service) is { } n => At(Now.ThirdPartyServices, n, ServicePage),
        _ when After(path, PlannedTask) is { } n => At(Now.ScheduledTasks, n, TaskPage),
        _ when After(path, Port) is { } n => At(Now.NetworkListeners, n, PortPage),
        _ when After(path, AddOn) is { } n => At(Now.BrowserExtensions, n, AddOnPage),
        _ when After(path, DriverFile) is { } n => At(Now.KernelDrivers, n, DriverFilePage),
        _ => null
    };

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);

    private static string? After(string path, string start) => path.StartsWith(start, StringComparison.Ordinal) ? path[start.Length..] : null;

    /// <summary>The page of one entry of a list. A new scan can have fewer.</summary>
    private static Page At<T>(List<T> all, string number, Func<T, Page> describe) =>
        int.TryParse(number, out var i) && i >= 0 && i < all.Count ? describe(all[i]) : PageParts.Gone("It is no longer there", "The last scan did not find it any more.");

    private string Counted(string fact, int count, string none) => count > 0 ? $"{count}" : _security.Scan!.Coverage.WhyUnknown(fact) is null ? none : NotKnown;

    private List<SecurityCheckResult> AntivirusChecks() => Now.Checks.FindAll(FindingPlaces.IsAboutAntivirus);

    private List<SecurityCheckResult> WindowsChecks() => Now.Checks.FindAll(c => !FindingPlaces.IsAboutAntivirus(c));

    private Page Hub()
    {
        if (_security.Scan is not { } scan) return new Page { Kind = PageKind.Hub, Title = ScreenNames.Security, Lead = _shell.Lead("Scan the PC to see how it is protected."), Buttons = _shell.Buttons(new PageButton(ButtonNames.ScanPc, _shell.Rescan)) };

        var problems = _problems(ScreenNames.Security).ToList();
        var unknown = Now.Checks.Count(c => c.Status == HealthStatus.Unknown);
        List<Group> groups = [];
        groups.AddGroup("Worth a look", problems, Tone.Wait, most: 4);
        groups.Add(new Group("Protection",
        [
            new Row("antivirus", TabNames.Antivirus) { Icon = PageIcon.Shield, Value = StateOf(AntivirusChecks()), Tone = ToneOf(AntivirusChecks()), Path = "security/antivirus" },
            new Row("windows", TabNames.WindowsProtection) { Icon = PageIcon.Windows, Value = StateOf(WindowsChecks()), Tone = ToneOf(WindowsChecks()), Path = "security/windows" },
            new Row("extra", TabNames.ExtraProtection) { Icon = PageIcon.Protected, Value = Now.ExtraProtections.Count > 0 ? $"{Now.ExtraProtections.Count(e => e.IsOn == true)} of {Now.ExtraProtections.Count} on" : NotKnown, Path = "security/extra" },
            new Row("holes", TabNames.KnownHoles) { Icon = PageIcon.Danger, Value = HolesInShort(), Tone = Now.AdvisoryMatches.Count > 0 ? Tone.Wait : Tone.Quiet, Path = "security/holes" }
        ]));
        var starting = Now.StartupEntries.Count + Now.ThirdPartyServices.Count + Now.ScheduledTasks.Count;
        groups.Add(new Group("Access",
        [
            new Row("start", TabNames.StartsWithWindows) { Icon = PageIcon.Startup, Value = Counted("SecurityPosture.StartupEntries", starting, "Nothing"), Path = "security/start" },
            new Row("network", TabNames.NetworkAccess) { Icon = PageIcon.Network, Value = Counted("SecurityPosture.NetworkListeners", Now.NetworkListeners.Where(l => l.IsExposedExternally).DistinctBy(l => l.ProcessName, StringComparer.OrdinalIgnoreCase).Count(), "Nothing"), Path = "security/network" },
            new Row("addons", TabNames.BrowserAddOns) { Icon = PageIcon.Web, Value = Counted("SecurityPosture.BrowserExtensions", Now.BrowserExtensions.Count, "None"), Path = "security/addons" },
            new Row("drivers", TabNames.DriverFiles) { Icon = PageIcon.Printer, Value = Counted("SecurityPosture.KernelDrivers", Now.KernelDrivers.Count, "None"), Path = "security/drivers" }
        ]));
        return new Page
        {
            Kind = PageKind.Hub, Title = ScreenNames.Security, Groups = groups,
            Lead = _shell.Lead(problems.Count > 0 ? $"{Words.Count(problems.Count, "thing")} to look at." : unknown > 0 || scan.Coverage.Checks.Count == 0 ? "Not everything could be checked." : "Nothing needs you."),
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
        groups.AddGroup(string.Empty, checks.Where(c => c != main).Select(CheckRow), most: 6);
        groups.Add(new Group(string.Empty, [new Row("list", "List of known malware") { Icon = PageIcon.List, Value = _security.LastDefenderUpdate is { Succeeded: true } run ? $"Updated here {PageParts.Ago(run.When).ToLowerInvariant()}" : string.Empty, Button = _shell.RowButton(ButtonNames.UpdateDefender, _security.UpdateDefenderAsync) }]));
        if (_security.LastMalwareScan is { } last) groups.Add(new Group("Last scan from here", [PageParts.Fact("When", Converters.Details.When(last.When)), new TextRow("said", last.Summary.Length > 0 ? last.Summary : last.Succeeded ? "It finished." : "It did not finish.")]) { Sign = last.Succeeded ? Tone.Good : Tone.Wait });
        if (main is { TechnicalDetails.Length: > 0 }) groups.AddTechnical(_shell, [new TextRow("details", main.TechnicalDetails)]);
        return new Page
        {
            Kind = PageKind.One, Icon = main?.Status == HealthStatus.Healthy ? PageIcon.Protected : PageIcon.Shield, Groups = groups,
            Title = main?.Status switch { HealthStatus.Healthy => "An antivirus is on", HealthStatus.Critical => "No antivirus is on", HealthStatus.AttentionRequired => "The antivirus needs you", _ => TabNames.Antivirus },
            Lead = _shell.Lead(main?.PlainSummary ?? "Not looked yet."),
            Buttons = _shell.Buttons(new PageButton(ButtonNames.MalwareScan, _security.ScanForMalwareAsync))
        };
    }

    private Page WindowsProtection()
    {
        var checks = WindowsChecks();
        List<Group> groups = [];
        groups.AddGroup("Needs a look", checks.Where(c => c.Status is HealthStatus.Critical or HealthStatus.AttentionRequired).OrderByDescending(c => c.Status == HealthStatus.Critical).Select(CheckRow), Tone.Wait, most: 8);
        groups.AddGroup("Not known", checks.Where(c => c.Status == HealthStatus.Unknown).Select(CheckRow), footer: "Windows shows some settings only to administrators.");
        groups.AddGroup("Fine", checks.Where(c => c.Status == HealthStatus.Healthy).Select(CheckRow), Tone.Good, most: 6);
        var isUnknown = checks.Exists(c => c.Status == HealthStatus.Unknown);
        if (groups.Count == 0) groups.Add(new Group(string.Empty, [new TextRow("none", "Not looked yet.")]));
        return new Page
        {
            Kind = PageKind.Hub, Title = TabNames.WindowsProtection, Groups = groups, Lead = _shell.Lead($"{checks.Count(c => c.Status == HealthStatus.Healthy)} of {checks.Count} settings are safe."),
            Buttons = _shell.Buttons(isUnknown ? new PageButton(ButtonNames.ProbeFirmware, _security.CheckAsAdministratorAsync, ButtonRole.Second) : null)
        };
    }

    private Row CheckRow(SecurityCheckResult check) => new(check.Id, check.Title)
    {
        Value = check.Status switch { HealthStatus.Healthy => "Safe", HealthStatus.Unknown => NotKnown, HealthStatus.Critical => "Not safe", _ => "Could be safer" }, Tone = PageParts.ToneOf(check.Status), Path = Check + check.Id,
        Button = check.SuggestedBrokerAction is { } action ? _shell.RowButton(VerbOf(action), () => _security.FixAsync(check)) : null
    };

    private static string VerbOf(BrokerActionId action) => action switch
    {
        BrokerActionId.DisableSmbV1 => ButtonNames.TurnOff,
        BrokerActionId.DefenderUpdateSignatures => ButtonNames.UpdateDefender,
        BrokerActionId.DefenderQuickScan => ButtonNames.MalwareScan,
        _ => ButtonNames.TurnOn
    };

    private Page CheckPage(string id)
    {
        if (Now.Checks.Find(c => c.Id == id) is not { } check) return PageParts.Gone("It is no longer there", "The last scan did not look at this setting.");
        var setting = ProtectionCatalog.Find(check.ProtectionId);
        List<Group> groups = [];
        var help = check.SuggestedBrokerAction is null && check.Status is HealthStatus.Critical or HealthStatus.AttentionRequired ? TodoList.HelpFor(check) : null;
        if (help is not null) groups.Add(new Group("What to do", help.Steps.Select((step, i) => new TextRow($"{i}", step, help.Steps.Count > 1 ? i + 1 : null))));
        else if (check.SuggestedBrokerAction is null && check.RecommendedActionText is { Length: > 0 } advice) groups.Add(new Group("What to do", [new TextRow("do", advice)]));
        if (setting is not null) groups.Add(new Group("Good to know", [new TextRow("may", setting.MayBreak)]));
        List<Row> technical = check.TechnicalDetails.Length > 0 ? [new TextRow("details", check.TechnicalDetails)] : [];
        if (id == "exploit.protection" && Now.ExploitProtectionSummary != check.PlainSummary) technical.Add(new TextRow("switches", Now.ExploitProtectionSummary)); // what the administrator check read
        groups.AddTechnical(_shell, technical);
        var isUnknown = check.Status == HealthStatus.Unknown;
        return new Page
        {
            Kind = PageKind.One, Icon = check.Status switch { HealthStatus.Healthy => PageIcon.Protected, HealthStatus.Critical => PageIcon.Danger, HealthStatus.AttentionRequired => PageIcon.Warning, _ => PageIcon.Look },
            Title = check.Title, Lead = _shell.Lead(check.PlainSummary), Groups = groups,
            Buttons = _shell.Buttons(
                check.SuggestedBrokerAction is { } action ? new PageButton(VerbOf(action), () => _security.FixAsync(check)) : help is not null ? new PageButton(ButtonNames.OpenInWindows, () => _shell.OpenWindows(help.Page))
                : isUnknown ? new PageButton(ButtonNames.ProbeFirmware, _security.CheckAsAdministratorAsync) : null,
                check.Status == HealthStatus.Healthy && _security.CanUndo(check.ProtectionId) ? new PageButton(ButtonNames.Undo, () => _security.UndoAsync(check.ProtectionId!), ButtonRole.Second) : null)
        };
    }

    // ---- extra protection

    private IEnumerable<(ExtraProtection State, ProtectionSetting Setting)> Extras() =>
        Now.ExtraProtections.Select(state => (state, ProtectionCatalog.Find(state.Id))).Where(e => e.Item2 is not null).Select(e => (e.state, e.Item2!));

    private Page ExtraProtection()
    {
        List<Group> groups = [];
        groups.AddGroup("Off", Extras().Where(e => e.State.IsOn == false).Select(e => ExtraRow(e.State, e.Setting)), most: 8, footer: "If a trusted app stops working, undo the newest one.");
        groups.AddGroup("On", Extras().Where(e => e.State.IsOn == true).Select(e => ExtraRow(e.State, e.Setting)), Tone.Good, most: 6);
        groups.AddGroup("Not known", Extras().Where(e => e.State.IsOn is null).Select(e => ExtraRow(e.State, e.Setting)), footer: "Microsoft Defender did not answer.");
        groups.Add(new Group("Not sure?", [new Row("audit", ButtonNames.EnableAuditRules) { Icon = PageIcon.List, Button = _shell.RowButton(ButtonNames.TurnOn, _security.OnlyWriteDownAsync) }]) { Footer = "Eight rules that block nothing and only write down risky behavior." });
        groups.Add(Now.AsrRules.Count > 0
            ? new Group("Attack rules of Defender", Now.AsrRules.Select((r, i) => new Row($"{i}", r.RuleName) { Value = ModeOf(r), Path = $"{Rule}{i}" })) { Most = 5 }
            : new Group("Attack rules of Defender", [PageParts.Empty(_security.Scan, "SecurityPosture.AsrRules", "None is set.")]));
        return new Page { Kind = PageKind.Hub, Title = TabNames.ExtraProtection, Lead = _shell.Lead("Windows leaves these off, because each can get in the way."), Groups = groups, Buttons = _shell.Buttons() };
    }

    private Row ExtraRow(ExtraProtection state, ProtectionSetting setting) => new(state.Id, setting.Title)
    {
        Path = Extra + state.Id,
        Button = state.IsOn == false ? _shell.RowButton(ButtonNames.TurnOn, () => _security.TurnOnAsync(state.Id, state.CurrentValue)) : state.IsOn == true && _security.CanUndo(state.Id) ? _shell.RowButton(ButtonNames.Undo, () => _security.UndoAsync(state.Id)) : null
    };

    private Page ExtraPage(string id)
    {
        if (Extras().FirstOrDefault(e => e.State.Id == id) is not { Setting: not null } extra) return PageParts.Gone("It is no longer there", "The last scan did not look at this protection.");
        var (state, setting) = extra;
        return new Page
        {
            Kind = PageKind.One, Icon = state.IsOn == true ? PageIcon.Protected : PageIcon.Shield, Title = setting.Title,
            Lead = _shell.Lead(state.IsOn is null ? "Microsoft Defender did not answer, so this could not be checked." : string.Empty),
            Groups = [new Group(string.Empty, [PageParts.Fact("Now", state.IsOn switch { true => "On", false => "Off", null => NotKnown }, state.IsOn == true ? Tone.Good : Tone.Quiet)]), new Group("What it does", [new TextRow("does", setting.WhatChanges)]), new Group("What may stop working", [new TextRow("may", setting.MayBreak)])],
            Buttons = _shell.Buttons(state.IsOn == false ? new PageButton(ButtonNames.TurnOn, () => _security.TurnOnAsync(id, state.CurrentValue)) : null, state.IsOn == true && _security.CanUndo(id) ? new PageButton(ButtonNames.Undo, () => _security.UndoAsync(id), ButtonRole.Second) : null)
        };
    }

    private static string ModeOf(AsrRuleStatus rule) => rule.Mode switch { "Block" or "Enabled" => "Blocks", "Audit" => "Only writes down", "Warn" => "Warns", "Disabled" or "Off" => "Off", _ => rule.Mode };

    private static Page RulePage(AsrRuleStatus rule) => new()
    {
        Kind = PageKind.One, Icon = PageIcon.Shield, Title = rule.RuleName,
        Groups = [new Group(string.Empty, [PageParts.Fact("Now", ModeOf(rule))]), new Group("Number at Microsoft", [new TextRow("id", rule.RuleId)])]
    };
}
