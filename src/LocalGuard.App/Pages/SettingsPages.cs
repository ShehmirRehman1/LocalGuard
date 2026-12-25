using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;

namespace LocalGuard.App.Pages;

/// <summary>Settings: which updates to install, how LocalGuard behaves, and LocalGuard itself.</summary>
public sealed class SettingsPages : IPageSource
{
    public const string Root = "settings";
    private const string DataPath = "settings/data";

    private static readonly (UpdateScope Scope, string Text)[] Scopes = [(UpdateScope.Everything, "All updates"), (UpdateScope.SecurityOnly, "Only security")];

    private readonly SettingsViewModel _settings;
    private readonly OwnUpdateViewModel _own;
    private readonly Shell _shell;
    private readonly UpdateSettingsPages _updates;

    public SettingsPages(SettingsViewModel settings, OwnUpdateViewModel own, Shell shell, UpdateSettingsPages updates)
    {
        (_settings, _own, _shell, _updates) = (settings, own, shell, updates);
        settings.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
        own.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
        updates.Changed += (_, _) => Changed?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Changed;

    public Page? Build(string path) => path switch
    {
        Root => Hub(),
        "settings/about" => About(),
        DataPath => Data(),
        _ when path.StartsWith(DataPath + "/", StringComparison.Ordinal) => DataPart(path[(DataPath.Length + 1)..]),
        _ => _updates.Build(path)
    };

    private static string DaysText(int days) => days == 0 ? "Don't wait" : Words.Count(days, "day");

    private static string HoursText(int hours) => hours switch { 0 => "Never", 24 => "Once a day", _ => $"Every {hours} hours" };

    /// <summary>A list of answers with values behind them. One that is not offered any more is still shown.</summary>
    private static ChoiceRow Choice<T>(string id, string title, IEnumerable<T> all, T chosen, Func<T, string> say, Action<T> change) where T : notnull
    {
        var values = all.Append(chosen).Distinct().ToList();
        return new ChoiceRow(id, title, [.. values.Select(say)], say(chosen), text => change(values.First(v => say(v) == text)));
    }

    private Page Hub()
    {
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
                    .. _updates.Rows()
                ]),
                new Group("LocalGuard",
                [
                    new SwitchRow("tray", SettingNames.KeepInTray, _settings.MinimizeToTray, on => _settings.MinimizeToTray = on),
                    Choice("background", SettingNames.RefreshInTray, SettingsViewModel.BackgroundHours, _settings.BackgroundCheckIntervalHours, HoursText, h => _settings.BackgroundCheckIntervalHours = h),
                    new SwitchRow("name", SettingNames.Anonymize, _settings.HidesPersonalDetails, on => _settings.HidesPersonalDetails = on),
                    new SwitchRow("technical", SettingNames.ExpandDetails, _settings.ShowsTechnicalDetails, on => _settings.ShowsTechnicalDetails = on),
                    Choice("keep", SettingNames.ScansKept, SettingsViewModel.ScansToKeep, _settings.RetentionCount, n => $"{n}", n => _settings.RetentionCount = n),
                    new Row("about", TabNames.AboutLocalGuard) { Value = _own.Newer is { } newer ? $"{newer.LatestVersion} is ready" : AppVersionInfo.CurrentVersion, Tone = _own.Newer is null ? Tone.Quiet : Tone.Wait, Path = "settings/about" },
                    new Row("data", TabNames.MyData) { Path = DataPath }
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
            _shell.Web("versions", ButtonNames.WhatIsNewInLocalGuard, AppUpdateService.ReleasesPageUrl)
        ]));

        var isBusy = _own.IsChecking || _own.IsInstalling;
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Logo, Title = $"LocalGuard {AppVersionInfo.CurrentVersion}", Lead = _own.Status,
            Buttons = isBusy ? [] : _shell.Buttons(_own.Newer is not null ? new PageButton(ButtonNames.UpdateNow, _own.InstallAsync) : new PageButton(ButtonNames.CheckForUpdates, () => _own.CheckAsync())), Groups = groups
        };
    }

    // ---- my data

    /// <summary>What the folders and files are called there, what that means, and the page that shows what is in it.</summary>
    private static readonly Dictionary<string, (string Name, PageIcon Icon)> KnownData = new(StringComparer.OrdinalIgnoreCase)
    {
        ["localguard.db"] = ("Scans, history and settings", PageIcon.Data),
        ["reports"] = ("Reports", PageIcon.Text),
        ["logs"] = ("Log", PageIcon.List),
        ["advisories"] = ("List of known vulnerabilities", PageIcon.Danger),
        ["Removed"] = ("Leftovers that were moved aside", PageIcon.Leftovers),
        ["Updates"] = ("Downloaded versions of LocalGuard", PageIcon.Update),
        ["ipc"] = ("Messages to the helper that has permission", PageIcon.Permission),
        ["tmp"] = ("Files in use for a moment", PageIcon.Time)
    };

    public void Opened(string path)
    {
        if (path == DataPath) _settings.ReadKept();
    }

    private Page Data()
    {
        var kept = _settings.Kept ?? [];
        List<Group> groups = [];
        groups.AddGroup(string.Empty, kept.Where(k => k.Files.Count > 0).OrderByDescending(k => k.Bytes).Select(k =>
        {
            var (name, icon) = KnownData.GetValueOrDefault(k.Name, (k.Name, PageIcon.Folder));
            return new Row(k.Name, name) { Icon = icon, Value = SizeText.Of(k.Bytes), Path = $"{DataPath}/{k.Name}" };
        }));
        groups.Add(new Group(string.Empty, [_shell.Folder("folder", ButtonNames.OpenInstallFolder, _settings.DataFolder)]));
        return new Page { Kind = PageKind.One, Icon = PageIcon.Data, Title = TabNames.MyData, Lead = _settings.Kept is null ? string.Empty : $"{SizeText.Of(kept.Sum(k => k.Bytes))} on this PC.", Groups = groups };
    }

    private Page DataPart(string name)
    {
        if (_settings.Kept?.FirstOrDefault(k => k.Name == name) is not { Files.Count: > 0 } kept) return PageParts.Gone("It is no longer there");
        return new Page
        {
            Kind = PageKind.One, Icon = PageIcon.Folder, Title = KnownData.TryGetValue(name, out var known) ? known.Name : name,
            Groups = [new Group(string.Empty, kept.Files.Select((f, i) => new Row($"{i}", f.Name) { Value = $"{Details.When(f.WrittenUtc)}  {SizeText.Of(f.Bytes)}", Outside = name == "reports" ? () => Open(f.Path) : null }))]
        };
    }

    private void Open(string file)
    {
        if (!ShellLauncher.OpenLocalPath(file, _settings.DataFolder, mustBeDirectory: false, out var error)) _shell.Notify(error ?? "It could not be opened.", ToastSeverity.Warning);
    }
}
