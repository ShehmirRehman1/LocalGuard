using System.Globalization;
using Avalonia;
using Avalonia.Styling;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

/// <summary>What the person chose. Every choice is saved at once.</summary>
public sealed class SettingsViewModel
{
    public const int FewestScans = 5;
    public const int MostScans = 200;

    private readonly LocalGuardDb _db;
    private readonly OfflineLicenseService _licenses;
    private readonly Shell _shell;
    private readonly Action _planChanged;

    /// <param name="planChanged">A choice decides which updates are installed.</param>
    public SettingsViewModel(LocalGuardDb db, OfflineLicenseService licenses, Shell shell, Action planChanged)
    {
        (_db, _licenses, _shell, _planChanged) = (db, licenses, shell, planChanged);
        License = licenses.GetCurrentEntitlement();
        if (Application.Current is { } app) app.RequestedThemeVariant = ThemeVariant.Dark;
    }

    public event EventHandler? Changed;

    /// <summary>How many hours may pass between two checks by itself. 0 is never.</summary>
    public static IReadOnlyList<int> BackgroundHours { get; } = [0, 6, 12, 24];
    public static IReadOnlyList<int> ScansToKeep { get; } = [10, 30, 60, 90, MostScans];

    public UpdateScope UpdateScope
    {
        get => _db.GetUpdateChoices().Scope;
        set => ChangePlan(() => _db.SetUpdateChoices(_db.GetUpdateChoices() with { Scope = value }));
    }

    public bool IncludePreviews
    {
        get => _db.GetUpdateChoices().IncludePreviews;
        set => ChangePlan(() => _db.SetUpdateChoices(_db.GetUpdateChoices() with { IncludePreviews = value }));
    }

    /// <summary>One of <see cref="UpdateHoldRules.WaitDayOptions"/>.</summary>
    public int WaitDays
    {
        get => _db.GetUpdateWaitDays();
        set => ChangePlan(() => _db.SetUpdateWaitDays(value));
    }

    /// <summary>Every scan asks on the internet for new versions, not only the button for updates.</summary>
    public bool ScansOnline { get => Is("ui.scan_online"); set => Set("ui.scan_online", value); }

    /// <summary>Closing the window leaves LocalGuard running beside the clock.</summary>
    public bool MinimizeToTray { get => Is("ui.minimize_to_tray"); set => Set("ui.minimize_to_tray", value); }
    public bool HidesPersonalDetails { get => Is("ui.anonymize_ai_exports", whenNotSet: true); set => Set("ui.anonymize_ai_exports", value); }
    public bool ShowsTechnicalDetails { get => Is("ui.technical_mode"); set => Set("ui.technical_mode", value); }
    public bool CheckAppUpdatesOnOnlineScan { get => Is("ui.check_app_updates_on_online_scan"); set => Set("ui.check_app_updates_on_online_scan", value); }
    public int BackgroundCheckIntervalHours { get => Number("ui.bg_check_hours", 0); set => Set("ui.bg_check_hours", value); }

    public int RetentionCount
    {
        get => Math.Clamp(Number("ui.retention_count", 30), FewestScans, MostScans);
        set => Set("ui.retention_count", Math.Clamp(value, FewestScans, MostScans));
    }

    public string DataFolder { get; } = LocalGuardDb.GetDefaultDataDirectory();
    public LicenseEntitlement License { get; private set; }

    /// <summary>What is typed right now.</summary>
    public string LicenseKey { get; set; } = string.Empty;

    /// <summary>Why the last key was not accepted, or empty.</summary>
    public string LicenseProblem { get; private set; } = string.Empty;

    public void ActivateLicense()
    {
        var result = _licenses.ActivateKey(LicenseKey ?? string.Empty);
        LicenseProblem = result.IsValid ? string.Empty : result.StatusMessage;
        License = _licenses.GetCurrentEntitlement();
        if (result.IsValid) LicenseKey = string.Empty;
        Remember("ActivateLicenseOffline", result.IsValid ? "Succeeded" : "Rejected", result.StatusMessage);
    }

    public void RemoveLicense()
    {
        _licenses.ClearLicense();
        License = _licenses.GetCurrentEntitlement();
        LicenseProblem = string.Empty;
        Remember("RemoveLicense", "Succeeded", License.StatusMessage);
    }

    private void Remember(string action, string result, string details)
    {
        _db.AppendAudit(new AuditRecord { Source = "Licensing", Action = action, Target = "LocalGuard", Reason = "Chosen in the settings", Result = result, Details = details });
        _shell.HistoryChanged();
        Tell();
    }

    private void ChangePlan(Action change)
    {
        change();
        _planChanged();
        Tell();
    }

    private bool Is(string key, bool whenNotSet = false) => bool.TryParse(_db.GetSetting(key), out var value) ? value : whenNotSet;

    private int Number(string key, int whenNotSet) => int.TryParse(_db.GetSetting(key), CultureInfo.InvariantCulture, out var value) ? value : whenNotSet;

    private void Set(string key, bool value) => Save(key, value ? "true" : "false");

    private void Set(string key, int value) => Save(key, value.ToString(CultureInfo.InvariantCulture));

    private void Save(string key, string value)
    {
        _db.SetSetting(key, value);
        Tell();
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
