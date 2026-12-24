using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;

namespace LocalGuard.App.Pages;

/// <summary>Settings: which updates to install, how LocalGuard behaves, and LocalGuard itself.</summary>
public sealed class SettingsPages : IPageSource
{
    public const string Root = "settings";

    private static readonly (UpdateScope Scope, string Text)[] Scopes = [(UpdateScope.Everything, "All updates"), (UpdateScope.SecurityOnly, "Only security")];

    private readonly SettingsViewModel _settings;
    private readonly OwnUpdateViewModel _own;
    private readonly Shell _shell;
    private readonly Func<(bool IsAutomatic, int Rules)> _updates;

    /// <param name="updates">Whether updates are installed by themselves, and how many apps have a rule.</param>
    public SettingsPages(SettingsViewModel settings, OwnUpdateViewModel own, Shell shell, Func<(bool IsAutomatic, int Rules)> updates)
    {
        (_settings, _own, _shell, _updates) = (settings, own, shell, updates);
        settings.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
        own.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "settings/about" => About(),
        "settings/license" => License(),
        _ => null
    };

    private static string DaysText(int days) => days == 0 ? "Don't wait" : PageParts.Count(days, "day");

    private static string HoursText(int hours) => hours switch { 0 => "Never", 24 => "Once a day", _ => $"Every {hours} hours" };

    /// <summary>A list of answers with values behind them. One that is not offered any more is still shown.</summary>
    private static ChoiceRow Choice<T>(string id, string title, IEnumerable<T> all, T chosen, Func<T, string> say, Action<T> change) where T : notnull
    {
        var values = all.Append(chosen).Distinct().ToList();
        return new ChoiceRow(id, title, [.. values.Select(say)], say(chosen), text => change(values.First(v => say(v) == text)));
    }

    private Page Hub()
    {
        var (isAutomatic, rules) = _updates();
        return new Page
        {
            Kind = PageKind.Hub, Title = ScreenNames.Settings,
            Groups =
            [
                new Group(ScreenNames.Updates,
                [
                    Choice("what", SettingNames.WhatToUpdate, Scopes.Select(s => s.Scope), _settings.UpdateScope, s => Scopes.First(x => x.Scope == s).Text, s => _settings.UpdateScope = s),
                    Choice("wait", SettingNames.WaitForNewVersions, UpdateHoldRules.WaitDayOptions, _settings.WaitDays, DaysText, d => _settings.WaitDays = d),
                    new SwitchRow("previews", SettingNames.PreviewVersions, _settings.IncludePreviews, on => _settings.IncludePreviews = on),
                    new SwitchRow("online", SettingNames.ScansOnline, _settings.ScansOnline, on => _settings.ScansOnline = on),
                    new Row("auto", TabNames.Automatic) { Value = isAutomatic ? "On" : "Off", Path = "updates/auto" },
                    new Row("rules", TabNames.Rules) { Value = rules == 0 ? "None" : $"{rules}", Path = "updates/rules" }
                ]) { Footer = "Updates that close known holes never wait." },
                new Group("LocalGuard",
                [
                    new SwitchRow("tray", SettingNames.KeepInTray, _settings.MinimizeToTray, on => _settings.MinimizeToTray = on),
                    Choice("background", SettingNames.RefreshInTray, SettingsViewModel.BackgroundHours, _settings.BackgroundCheckIntervalHours, HoursText, h => _settings.BackgroundCheckIntervalHours = h),
                    new SwitchRow("name", SettingNames.Anonymize, _settings.HidesPersonalDetails, on => _settings.HidesPersonalDetails = on),
                    new SwitchRow("technical", SettingNames.ExpandDetails, _settings.ShowsTechnicalDetails, on => _settings.ShowsTechnicalDetails = on),
                    Choice("keep", SettingNames.ScansKept, SettingsViewModel.ScansToKeep, _settings.RetentionCount, n => $"{n}", n => _settings.RetentionCount = n),
                    new Row("about", TabNames.AboutLocalGuard) { Value = _own.Newer is { } newer ? $"{newer.LatestVersion} is ready" : AppVersionInfo.CurrentVersion, Tone = _own.Newer is null ? Tone.Quiet : Tone.Wait, Path = "settings/about" }
                ])
            ]
        };
    }

    private Page About()
    {
        List<Group> groups = [];
        if (_own.Newer?.ReleaseNotesSummary is { Length: > 0 } news) groups.Add(new Group($"New in {_own.Newer.LatestVersion}", [new TextRow("news", news)]));
        groups.Add(new Group(string.Empty,
        [
            new SwitchRow("own", SettingNames.CheckOwnUpdates, _settings.CheckAppUpdatesOnOnlineScan, on => _settings.CheckAppUpdatesOnOnlineScan = on),
            _shell.Web("versions", ButtonNames.WhatIsNewInLocalGuard, AppUpdateService.ReleasesPageUrl),
            new Row("license", TabNames.License) { Value = NameOf(_settings.License), Path = "settings/license" },
            _shell.Folder("data", ButtonNames.MyData, _settings.DataFolder)
        ]) { Footer = "Your data stays on this PC." });

        var isBusy = _own.IsChecking || _own.IsInstalling;
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Protected, Title = $"LocalGuard {AppVersionInfo.CurrentVersion}", Lead = _own.Status.Length > 0 ? _own.Status : "It asks for a newer version only when you want it.",
            Buttons = isBusy ? [] : _shell.Buttons(_own.Newer is not null ? new PageButton(ButtonNames.UpdateNow, _own.InstallAsync) : new PageButton(ButtonNames.CheckForUpdates, () => _own.CheckAsync())), Groups = groups
        };
    }

    private static string NameOf(LicenseEntitlement license) => license is { IsValid: true, Tier: not LicenseTier.Personal } ? $"{license.Tier}" : "Personal";

    private Page License()
    {
        var license = _settings.License;
        if (license is { IsValid: true, Tier: not LicenseTier.Personal })
        {
            return new Page
            {
                Kind = PageKind.One, Icon = PageIcon.Key, Title = "Your license is active", Lead = "Checked on this PC, without internet.", Buttons = [new PageButton(ButtonNames.RemoveLicense, _settings.RemoveLicense, ButtonRole.Second)],
                Groups =
                [
                    new Group(string.Empty,
                    [
                        PageParts.Fact("Kind", $"{license.Tier}"), PageParts.Fact("For", license.HolderName), PageParts.Fact("Until", license.ExpiresUtc is { } end ? Converters.Details.Day(end) : "No end"), PageParts.Fact("Number", license.LicenseId ?? "None")
                    ])
                ]
            };
        }

        var problem = _settings.LicenseProblem.Length > 0 ? _settings.LicenseProblem : license.IsValid ? string.Empty : license.StatusMessage;
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Key, Title = "Enter your license key", Lead = problem.Length > 0 ? problem : "It is checked on this PC, without internet.",
            Buttons = license.LicenseId is null ? [] : [new PageButton(ButtonNames.RemoveLicense, _settings.RemoveLicense, ButtonRole.Second)],
            Groups = [new Group(string.Empty, [new InputRow("key", "License key", _settings.LicenseKey, text => _settings.LicenseKey = text, new RowButton(ButtonNames.ActivateLicense, () => { _settings.ActivateLicense(); return Task.CompletedTask; }))]) { Footer = "Without a key, LocalGuard is free and can do the same." }]
        };
    }
}
