using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>One choice for how long brand-new versions wait.</summary>
public sealed record UpdateWaitOption(int Days)
{
    public string Label => Days switch
    {
        0 => "Don't wait",
        1 => "1 day",
        _ => $"{Days} days"
    };
}

public sealed partial class SettingsViewModel : ObservableObject, IDisposable
{
    private readonly LocalGuardDb _db;
    private readonly OfflineLicenseService _licenseService;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;
    private readonly Action _onExclusionsChanged;
    private readonly Action<UpdateChoices> _onChoicesChanged;
    private readonly Action<string, string?>? _onNavigate;
    private readonly Action<bool>? _onTechnicalModeChanged;
    private readonly AppUpdateService _appUpdateService;
    private readonly bool _ownsAppUpdateService;
    private readonly Func<ActionConfirmationSpec, Task<bool>>? _onConfirmSpec;
    private readonly Action<string, ToastSeverity>? _onNotify;
    private readonly Action<AppUpdateCheckResult>? _onAppUpdateAvailable;
    private AppUpdateCheckResult? _availableAppUpdate;

    [ObservableProperty] private string _licenseKeyInput = string.Empty;
    [ObservableProperty] private LicenseEntitlement _currentEntitlement;
    [ObservableProperty] private UpdateScope _selectedUpdateScope;
    [ObservableProperty] private bool _includePreviews;
    [ObservableProperty] private UpdateWaitOption _selectedUpdateWait;
    [ObservableProperty] private bool _allowScheduledUpdatesOnMetered;
    [ObservableProperty] private int _retentionCount;
    [ObservableProperty] private bool _minimizeToTray;
    [ObservableProperty] private bool _anonymizeAiExports;
    [ObservableProperty] private bool _expandTechnicalByDefault;
    [ObservableProperty] private int _backgroundCheckIntervalHours;
    [ObservableProperty] private string _newExcludePackageId = string.Empty;
    [ObservableProperty] private string? _selectedAppToExclude;
    [ObservableProperty] private string _dataDirectoryPath = LocalGuardDb.GetDefaultDataDirectory();
    [ObservableProperty] private string _advisoryCachePath;
    [ObservableProperty] private string _currentAppVersionText = $"LocalGuard v{AppVersionInfo.CurrentVersion}";
    [ObservableProperty] private string _appUpdateStatusText = "Not checked yet — stays offline until you check.";
    [ObservableProperty] private bool _checkAppUpdatesOnOnlineScan;
    [ObservableProperty] private bool _isCheckingAppUpdate;
    [ObservableProperty] private bool _isDownloadingAppUpdate;
    [ObservableProperty] private bool _hasAppUpdateAvailable;
    [ObservableProperty] private string _availableAppUpdateSummary = string.Empty;

    public int[] BackgroundCheckOptions { get; } = [0, 6, 12, 24];
    public UpdateScope[] UpdateScopeOptions { get; } = Enum.GetValues<UpdateScope>();
    public UpdateWaitOption[] UpdateWaitOptions { get; } = [.. UpdateHoldRules.WaitDayOptions.Select(d => new UpdateWaitOption(d))];
    public ObservableCollection<string> ExcludedPackageIds { get; } = [];
    public ObservableCollection<string> DiscoveredPackageIdChoices { get; } = [];

    public SettingsViewModel(
        LocalGuardDb db,
        OfflineLicenseService licenseService,
        LocalAdvisoryService advisories,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        Action onExclusionsChanged,
        Action<UpdateChoices> onChoicesChanged,
        Action<string, string?>? onNavigate = null,
        Action<bool>? onTechnicalModeChanged = null,
        AppUpdateService? appUpdateService = null,
        Func<ActionConfirmationSpec, Task<bool>>? onConfirmSpec = null,
        Action<string, ToastSeverity>? onNotify = null,
        Action<AppUpdateCheckResult>? onAppUpdateAvailable = null)
    {
        _db = db;
        _licenseService = licenseService;
        _advisoryCachePath = advisories.HoleFeed.FilePath;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
        _onExclusionsChanged = onExclusionsChanged;
        _onChoicesChanged = onChoicesChanged;
        _onNavigate = onNavigate;
        _onTechnicalModeChanged = onTechnicalModeChanged;
        _ownsAppUpdateService = appUpdateService is null;
        _appUpdateService = appUpdateService ?? new AppUpdateService();
        _onConfirmSpec = onConfirmSpec;
        _onNotify = onNotify;
        _onAppUpdateAvailable = onAppUpdateAvailable;

        (_selectedUpdateScope, _includePreviews) = _db.GetUpdateChoices();
        _selectedUpdateWait = new UpdateWaitOption(_db.GetUpdateWaitDays());
        _allowScheduledUpdatesOnMetered = _db.GetAllowScheduledUpdatesOnMetered();
        _retentionCount = int.TryParse(_db.GetSetting("ui.retention_count"), out var ret)
            ? Math.Clamp(ret, 5, 200)
            : 30;
        _minimizeToTray = string.Equals(_db.GetSetting("ui.minimize_to_tray"), "true", StringComparison.OrdinalIgnoreCase);
        _anonymizeAiExports = !string.Equals(_db.GetSetting("ui.anonymize_ai_exports"), "false", StringComparison.OrdinalIgnoreCase);
        _expandTechnicalByDefault = string.Equals(_db.GetSetting("ui.technical_mode"), "true", StringComparison.OrdinalIgnoreCase);
        _checkAppUpdatesOnOnlineScan = string.Equals(_db.GetSetting("ui.check_app_updates_on_online_scan"), "true", StringComparison.OrdinalIgnoreCase);
        _backgroundCheckIntervalHours = int.TryParse(_db.GetSetting("ui.bg_check_hours"), out var hrs) ? hrs : 0;
        _currentEntitlement = _licenseService.GetCurrentEntitlement();
        ViewModelHelpers.ReplaceCollection(ExcludedPackageIds, _db.GetExcludedPackageIds());
        ApplyTheme();
    }

    /// <summary>Starts the downloaded installer. Returns what went wrong, or null when it is ready and waits for LocalGuard to close.</summary>
    internal Func<string, string, string?, Task<string?>> StartInstaller { get; init; } = OwnInstaller.StartAsync;

    /// <summary>Ends LocalGuard, because an installer cannot replace the files of a running program.</summary>
    internal Action? CloseForInstaller { get; set; }

    /// <summary>True while a check or an update runs, which must not be cut off.</summary>
    internal Func<bool> IsWorking { get; set; } = () => false;

    /// <summary>Keeps other work from starting while the installer waits. False when something is running already.</summary>
    internal Func<bool> TryBegin { get; set; } = () => true;

    internal Action End { get; set; } = () => { };

    partial void OnSelectedUpdateScopeChanged(UpdateScope value) => SaveUpdateChoices();

    partial void OnIncludePreviewsChanged(bool value) => SaveUpdateChoices();

    private void SaveUpdateChoices()
    {
        var choices = new UpdateChoices(SelectedUpdateScope, IncludePreviews);
        _db.SetUpdateChoices(choices);
        _onChoicesChanged(choices);
    }

    partial void OnSelectedUpdateWaitChanged(UpdateWaitOption value)
    {
        if (value is null) return; // the list clears its selection while it is being rebuilt
        _db.SetUpdateWaitDays(value.Days);
        _onExclusionsChanged();
    }

    partial void OnAllowScheduledUpdatesOnMeteredChanged(bool value) => _db.SetAllowScheduledUpdatesOnMetered(value);

    partial void OnRetentionCountChanged(int value)
    {
        var clamped = Math.Clamp(value, 5, 200);
        if (clamped != value)
        {
            RetentionCount = clamped;
            return;
        }
        _db.SetSetting("ui.retention_count", clamped.ToString(CultureInfo.InvariantCulture));
    }

    partial void OnMinimizeToTrayChanged(bool value) => _db.SetSetting("ui.minimize_to_tray", value ? "true" : "false");
    partial void OnAnonymizeAiExportsChanged(bool value) => _db.SetSetting("ui.anonymize_ai_exports", value ? "true" : "false");
    partial void OnExpandTechnicalByDefaultChanged(bool value)
    {
        _db.SetSetting("ui.technical_mode", value ? "true" : "false");
        _onTechnicalModeChanged?.Invoke(value);
    }
    partial void OnCheckAppUpdatesOnOnlineScanChanged(bool value) =>
        _db.SetSetting("ui.check_app_updates_on_online_scan", value ? "true" : "false");
    partial void OnBackgroundCheckIntervalHoursChanged(int value) => _db.SetSetting("ui.bg_check_hours", value.ToString(CultureInfo.InvariantCulture));

    partial void OnSelectedAppToExcludeChanged(string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            NewExcludePackageId = value;
        }
    }

    public void UpdateAvailableAppChoices(IReadOnlyList<InstalledApplication> apps)
    {
        var ids = apps
            .Select(a => string.IsNullOrWhiteSpace(a.PackageId) ? a.Name : a.PackageId!)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(id => id, StringComparer.OrdinalIgnoreCase)
            .ToList();
        ViewModelHelpers.ReplaceCollection(DiscoveredPackageIdChoices, ids);
    }

    [RelayCommand]
    private void OpenUpdateRules() => _onNavigate?.Invoke("Updates", "Rules");

    [RelayCommand]
    private void OpenScheduledTasks() => _onNavigate?.Invoke("Recovery", "Restore");

    public void AddExclusionById(string packageId)
    {
        var id = (packageId ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(id)) return;
        if (!ExcludedPackageIds.Contains(id, StringComparer.OrdinalIgnoreCase))
        {
            ExcludedPackageIds.Add(id);
            _db.SetExcludedPackageIds(ExcludedPackageIds);
            _onExclusionsChanged();
            _setShellStatus($"Excluded '{id}' from automated update plans.");
        }
    }

    [RelayCommand]
    private void AddExclusion()
    {
        var id = (NewExcludePackageId ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(id)) return;
        NewExcludePackageId = string.Empty;
        SelectedAppToExclude = null;
        AddExclusionById(id);
    }

    [RelayCommand]
    private void RemoveExclusion(string? packageId)
    {
        if (string.IsNullOrWhiteSpace(packageId)) return;
        var match = ExcludedPackageIds.FirstOrDefault(x => x.Equals(packageId, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
        {
            ExcludedPackageIds.Remove(match);
            _db.SetExcludedPackageIds(ExcludedPackageIds);
            _onExclusionsChanged();
            _setShellStatus($"Removed '{match}' from exclusions.");
        }
    }

    [RelayCommand]
    private void ActivateLicense()
    {
        var result = _licenseService.ActivateKey(LicenseKeyInput ?? string.Empty);
        CurrentEntitlement = result;
        _setShellStatus(result.StatusMessage);
        _db.AppendAudit(new AuditRecord
        {
            Source = "Licensing",
            Action = "ActivateLicenseOffline",
            Target = result.Tier.ToString(),
            Reason = "User activated offline license key",
            Result = result.IsValid ? "Succeeded" : "Rejected",
            Details = result.StatusMessage
        });
        _onHistoryChanged();
    }

    [RelayCommand]
    private void ClearLicense()
    {
        _licenseService.ClearLicense();
        LicenseKeyInput = string.Empty;
        CurrentEntitlement = _licenseService.GetCurrentEntitlement();
        _setShellStatus(CurrentEntitlement.StatusMessage);
    }

    [RelayCommand]
    private void OpenDataFolder()
    {
        try
        {
            Directory.CreateDirectory(DataDirectoryPath);
            if (!ShellLauncher.OpenLocalPath(DataDirectoryPath, DataDirectoryPath, mustBeDirectory: true, out var error))
            {
                _setShellStatus($"Could not open data folder: {error}");
            }
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Settings", "The data folder could not be opened", ex);
            _setShellStatus($"Could not open data folder: {ex.Message}");
        }
    }

    [RelayCommand]
    private void CheckForAppUpdates() => _ = CheckForAppUpdatesAsync(silentIfUpToDate: false);

    public async Task CheckForAppUpdatesAsync(bool silentIfUpToDate = false)
    {
        if (IsCheckingAppUpdate || IsDownloadingAppUpdate) return;
        IsCheckingAppUpdate = true;
        if (!silentIfUpToDate)
        {
            AppUpdateStatusText = "Checking GitHub Releases…";
        }

        try
        {
            var result = await _appUpdateService.CheckForUpdateAsync();
            AppUpdateStatusText = result.StatusMessage;

            if (result.IsUpdateAvailable)
            {
                _availableAppUpdate = result;
                HasAppUpdateAvailable = true;
                AvailableAppUpdateSummary = result.ReleaseNotesSummary ?? string.Empty;
                _onAppUpdateAvailable?.Invoke(result);
                if (!silentIfUpToDate)
                {
                    _setShellStatus(result.StatusMessage);
                    _onNotify?.Invoke(result.StatusMessage, ToastSeverity.Info);
                }
            }
            else
            {
                _availableAppUpdate = null;
                HasAppUpdateAvailable = false;
                AvailableAppUpdateSummary = string.Empty;
                if (!silentIfUpToDate)
                {
                    _setShellStatus(result.StatusMessage);
                    var sev = result.ErrorMessage is null ? ToastSeverity.Success : ToastSeverity.Warning;
                    _onNotify?.Invoke(result.StatusMessage, sev);
                }
            }

            _db.AppendAudit(new AuditRecord
            {
                Source = "AppUpdates",
                Action = "CheckForAppUpdates",
                Target = result.LatestVersion ?? AppVersionInfo.CurrentVersion,
                Reason = silentIfUpToDate ? "Opt-in check during online scan" : "User checked for LocalGuard updates",
                Result = result.ErrorMessage is not null ? "Failed" : result.IsUpdateAvailable ? "UpdateAvailable" : "UpToDate",
                Details = result.StatusMessage
            });
            _onHistoryChanged();
        }
        finally
        {
            IsCheckingAppUpdate = false;
        }
    }

    [RelayCommand]
    private async Task DownloadAndInstallAppUpdateAsync()
    {
        var release = _availableAppUpdate;
        if (release is null || !release.IsUpdateAvailable || IsDownloadingAppUpdate) return;

        if (string.IsNullOrWhiteSpace(release.InstallerDownloadUrl) || string.IsNullOrWhiteSpace(release.ChecksumsDownloadUrl))
        {
            OpenAppReleaseNotes();
            return;
        }

        if (IsWorking())
        {
            SayStillWorking();
            return;
        }

        IsDownloadingAppUpdate = true;
        AppUpdateStatusText = $"Downloading LocalGuard {release.LatestVersion}…";
        try
        {
            var updatesDir = Path.Combine(DataDirectoryPath, "Updates");
            var download = await _appUpdateService.DownloadAndVerifyInstallerAsync(release, updatesDir);
            if (!download.Succeeded || string.IsNullOrWhiteSpace(download.VerifiedFilePath))
            {
                AppUpdateStatusText = download.ErrorMessage ?? "Update download failed.";
                _setShellStatus(AppUpdateStatusText);
                _onNotify?.Invoke(AppUpdateStatusText, ToastSeverity.Error);
                return;
            }

            AppUpdateStatusText = $"LocalGuard {release.LatestVersion} is downloaded and checked.";

            var spec = new ActionConfirmationSpec
            {
                Title = $"Update LocalGuard to {release.LatestVersion}",
                Target = release.InstallerFileName ?? $"LocalGuard v{release.LatestVersion}",
                Safety = SafetyClassification.Elevated,
                WhatChanges = "Replaces the program files of LocalGuard. LocalGuard closes, a small window shows the progress, and LocalGuard opens again.",
                WhatStaysUntouched = "Your reports, logs and saved setup lists. History and settings stay too, unless the new version stores them in another way. Then they start again empty.",
                ElevationNote = "Administrator (UAC) prompt · ~30 seconds",
                AdminPromptNote = AdminPrompt.ForFile(download.VerifiedFilePath),
                UndoNote = "Previous installers remain available on GitHub Releases.",
                ConfirmVerb = "Update LocalGuard"
            };

            var confirmed = _onConfirmSpec is not null && await _onConfirmSpec(spec);
            if (!confirmed)
            {
                AppUpdateStatusText = $"LocalGuard was not updated. {release.LatestVersion} is still available.";
                _setShellStatus(AppUpdateStatusText);
                return;
            }

            if (!TryBegin())
            {
                SayStillWorking();
                return;
            }

            AppUpdateStatusText = "Windows asks for your permission. LocalGuard closes when you choose Yes.";
            if (await StartInstaller(download.VerifiedFilePath, updatesDir, download.ActualSha256) is { } launchErr)
            {
                End();
                AppUpdateStatusText = $"LocalGuard was not updated. {launchErr}";
                _setShellStatus(AppUpdateStatusText);
                _onNotify?.Invoke(AppUpdateStatusText, ToastSeverity.Error);
                return;
            }

            AppUpdateStatusText = $"LocalGuard {release.LatestVersion} is being installed.";
            _setShellStatus(AppUpdateStatusText);
            _db.AppendAudit(new AuditRecord
            {
                Source = "AppUpdates",
                Action = "LaunchVerifiedInstaller",
                Target = release.InstallerFileName ?? string.Empty,
                Reason = $"User approved verified upgrade to v{release.LatestVersion}",
                Result = "Succeeded",
                Details = $"SHA-256 verified: {download.ActualSha256}"
            });
            _onHistoryChanged();
            CloseForInstaller?.Invoke();
        }
        finally
        {
            IsDownloadingAppUpdate = false;
        }
    }

    private void SayStillWorking()
    {
        AppUpdateStatusText = "LocalGuard is still working. Update it when that is done.";
        _onNotify?.Invoke(AppUpdateStatusText, ToastSeverity.Info);
    }

    [RelayCommand]
    private void OpenAppReleaseNotes()
    {
        var url = _availableAppUpdate?.ReleasePageUrl ?? AppUpdateService.ReleasesPageUrl;
        if (!ShellLauncher.OpenHttpsUrl(url, out var error))
        {
            _setShellStatus($"Could not open release notes: {error}");
        }
    }

    public void Dispose()
    {
        if (_ownsAppUpdateService)
        {
            _appUpdateService.Dispose();
        }
    }

    private static void ApplyTheme()
    {
        if (Application.Current is null) return;
        Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
    }
}
