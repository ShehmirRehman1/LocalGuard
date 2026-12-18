using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly OfflineLicenseService _licenseService;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;
    private readonly Action _onExclusionsChanged;
    private readonly Action<MaintenanceProfile> _onProfileChanged;
    private readonly Action<string, string?>? _onNavigate;
    private readonly Action<bool>? _onTechnicalModeChanged;

    [ObservableProperty] private string _licenseKeyInput = string.Empty;
    [ObservableProperty] private LicenseEntitlement _currentEntitlement;
    [ObservableProperty] private string _selectedTheme;
    [ObservableProperty] private MaintenanceProfile _selectedProfile;
    [ObservableProperty] private int _retentionCount;
    [ObservableProperty] private bool _minimizeToTray;
    [ObservableProperty] private bool _anonymizeAiExports;
    [ObservableProperty] private bool _expandTechnicalByDefault;
    [ObservableProperty] private int _backgroundCheckIntervalHours;
    [ObservableProperty] private string _newExcludePackageId = string.Empty;
    [ObservableProperty] private string? _selectedAppToExclude;
    [ObservableProperty] private string _dataDirectoryPath = LocalGuardDb.GetDefaultDataDirectory();
    [ObservableProperty] private string _advisoryCachePath;

    public string[] ThemeOptions { get; } = ["macOS Dark"];
    public int[] BackgroundCheckOptions { get; } = [0, 6, 12, 24];
    public MaintenanceProfile[] ProfileOptions { get; } = Enum.GetValues<MaintenanceProfile>();
    public ObservableCollection<string> ExcludedPackageIds { get; } = [];
    public ObservableCollection<string> DiscoveredPackageIdChoices { get; } = [];

    public SettingsViewModel(
        LocalGuardDb db,
        OfflineLicenseService licenseService,
        LocalAdvisoryService advisories,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        Action onExclusionsChanged,
        Action<MaintenanceProfile> onProfileChanged,
        Action<string, string?>? onNavigate = null,
        Action<bool>? onTechnicalModeChanged = null)
    {
        _db = db;
        _licenseService = licenseService;
        _advisoryCachePath = advisories.CacheFilePath;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
        _onExclusionsChanged = onExclusionsChanged;
        _onProfileChanged = onProfileChanged;
        _onNavigate = onNavigate;
        _onTechnicalModeChanged = onTechnicalModeChanged;

        _selectedTheme = "macOS Dark";
        _selectedProfile = _db.GetMaintenanceProfile();
        _retentionCount = int.TryParse(_db.GetSetting("ui.retention_count"), out var ret)
            ? Math.Clamp(ret, 5, 200)
            : 30;
        _minimizeToTray = string.Equals(_db.GetSetting("ui.minimize_to_tray"), "true", StringComparison.OrdinalIgnoreCase);
        _anonymizeAiExports = !string.Equals(_db.GetSetting("ui.anonymize_ai_exports"), "false", StringComparison.OrdinalIgnoreCase);
        _expandTechnicalByDefault = string.Equals(_db.GetSetting("ui.technical_mode"), "true", StringComparison.OrdinalIgnoreCase);
        _backgroundCheckIntervalHours = int.TryParse(_db.GetSetting("ui.bg_check_hours"), out var hrs) ? hrs : 0;
        _currentEntitlement = _licenseService.GetCurrentEntitlement();
        ViewModelHelpers.ReplaceCollection(ExcludedPackageIds, _db.GetExcludedPackageIds());
        ApplyTheme();
    }

    partial void OnSelectedThemeChanged(string value)
    {
        const string lockedTheme = "macOS Dark";
        if (!string.Equals(value, lockedTheme, StringComparison.Ordinal))
        {
            SelectedTheme = lockedTheme;
            return;
        }
        _db.SetSetting("ui.theme", lockedTheme);
        ApplyTheme();
    }

    partial void OnSelectedProfileChanged(MaintenanceProfile value)
    {
        _db.SetMaintenanceProfile(value);
        _onProfileChanged(value);
    }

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
            _setShellStatus($"Could not open data folder: {ex.Message}");
        }
    }

    private static void ApplyTheme()
    {
        if (Application.Current is null) return;
        Application.Current.RequestedThemeVariant = ThemeVariant.Dark;
    }
}
