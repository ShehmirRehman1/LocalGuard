using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public sealed partial class SecurityViewModel : ObservableObject
{
    private readonly LocalAdvisoryService _advisories;
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string?, string, Task<bool>> _runBroker;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private ScanCoverage _coverage = new();
    [ObservableProperty] private bool _hasScanned;
    [ObservableProperty] private string _advisoryCatalogText = "Apps not checked yet";
    [ObservableProperty] private string _advisoriesEmptyTitle = "Not checked yet";
    [ObservableProperty] private string _advisoriesEmptySubtitle = "Run a scan from the sidebar to compare your apps with known security holes.";
    [ObservableProperty] private string _uncheckedAppsTitle = string.Empty;
    [ObservableProperty] private string _uncheckedAppsText = string.Empty;
    [ObservableProperty] private bool _hasUncheckedApps;
    [ObservableProperty] private bool _isAdvisoryResultReliable;
    [ObservableProperty] private string _exploitProtectionText = "Standard Windows exploit protection";
    [ObservableProperty] private string _asrRulesSummaryText = "0 Attack Surface Reduction rules active";
    [ObservableProperty] private string _securitySearchQuery = string.Empty;
    [ObservableProperty] private string _searchPlaceholder = "Filter security checks…";
    [ObservableProperty] private bool _hasSecuritySearchQuery;
    [ObservableProperty] private bool _isTechnicalMode;
    [ObservableProperty] private string _activeSubView = "Posture";
    [ObservableProperty] private SecurityCheckResult? _selectedSecurityCheck;
    [ObservableProperty] private bool _selectedCheckIsUnknown;
    [ObservableProperty] private HealthStatus _overallSecurityStatus = HealthStatus.Unknown;
    [ObservableProperty] private string _securityScoreDisplay = "—";
    [ObservableProperty] private double _securityScoreSweepAngle;
    [ObservableProperty] private string _postureEmptyTitle = "Not checked yet";
    [ObservableProperty] private string _postureEmptySubtitle = "Run a local scan from the sidebar to check Firewall, SmartScreen, BitLocker, UAC, and more.";

    public ObservableCollection<SecurityCheckResult> SecurityChecks { get; } = [];
    public ObservableCollection<SecurityCheckResult> FilteredSecurityChecks { get; } = [];
    public ObservableCollection<VulnerabilityAdvisoryMatch> AdvisoryMatches { get; } = [];
    public ObservableCollection<VulnerabilityAdvisoryMatch> FilteredAdvisoryMatches { get; } = [];
    public ObservableCollection<ClosedHoleGroup> FilteredClosedHoles { get; } = [];
    public ObservableCollection<AsrRuleStatus> AsrRules { get; } = [];
    public ObservableCollection<AsrRuleStatus> FilteredAsrRules { get; } = [];
    public ObservableCollection<StartupEntry> StartupEntries { get; } = [];
    public ObservableCollection<StartupEntry> FilteredStartupEntries { get; } = [];
    public ObservableCollection<BrowserExtension> FilteredExtensions { get; } = [];
    public ObservableCollection<ServiceSecurityEntry> ThirdPartyServices { get; } = [];
    public ObservableCollection<ServiceSecurityEntry> FilteredThirdPartyServices { get; } = [];
    public ObservableCollection<ScheduledTaskEntry> ScheduledTasks { get; } = [];
    public ObservableCollection<ScheduledTaskEntry> FilteredScheduledTasks { get; } = [];
    public ObservableCollection<NetworkListenerEntry> NetworkListeners { get; } = [];
    public ObservableCollection<NetworkListenerEntry> FilteredNetworkListeners { get; } = [];
    public ObservableCollection<string> CustomHostsEntries { get; } = [];
    public ObservableCollection<string> FilteredCustomHostsEntries { get; } = [];
    public ObservableCollection<KernelDriverFile> FilteredDriverFiles { get; } = [];

    public SecurityViewModel(
        LocalAdvisoryService advisories,
        LocalGuardDb db,
        Func<BrokerActionId, string?, string?, string, Task<bool>> runBroker,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Action<string> setShellStatus,
        Action onHistoryChanged)
    {
        _advisories = advisories;
        _db = db;
        _runBroker = runBroker;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;
    }

    partial void OnSelectedSecurityCheckChanged(SecurityCheckResult? value)
    {
        SelectedCheckIsUnknown = value is { Status: HealthStatus.Unknown };
        UpdateSelectedCheckUndo();
    }

    partial void OnActiveSubViewChanged(string value)
    {
        SearchPlaceholder = value switch
        {
            "Advisories" => "Filter advisories or products…",
            "Asr" => "Filter protection rules…",
            "Persistence" => "Filter startup, extensions, ports…",
            _ => "Filter security checks…"
        };
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        Coverage = snapshot.Coverage;
        _snapshot = snapshot;
        HasScanned = true;
        UpdateAdvisoryTexts(snapshot.SecurityPosture);
        ExploitProtectionText = string.IsNullOrWhiteSpace(snapshot.SecurityPosture.ExploitProtectionSummary)
            ? "Exploit protection could not be read"
            : snapshot.SecurityPosture.ExploitProtectionSummary;
        AsrRulesSummaryText = snapshot.SecurityPosture.AsrRules.Count == 0
            ? "No custom Attack Surface Reduction rules configured"
            : $"{snapshot.SecurityPosture.AsrRules.Count} Attack Surface Reduction rule(s) configured";

        var total = snapshot.SecurityPosture.Checks.Count;
        var healthy = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Healthy);
        OverallSecurityStatus = total == 0
            ? HealthStatus.Unknown
            : healthy == total
                ? HealthStatus.Healthy
                : snapshot.SecurityPosture.Checks.Any(c => c.Status == HealthStatus.Critical)
                    ? HealthStatus.Critical
                    : HealthStatus.AttentionRequired;
        SecurityScoreDisplay = total > 0 ? $"{healthy}/{total}" : "—";
        SecurityScoreSweepAngle = total > 0 ? (healthy / (double)total) * 360.0 : 0.0;

        ViewModelHelpers.ReplaceCollection(SecurityChecks, snapshot.SecurityPosture.Checks);
        ViewModelHelpers.ReplaceCollection(AdvisoryMatches, snapshot.SecurityPosture.AdvisoryMatches);
        ViewModelHelpers.ReplaceCollection(AsrRules, snapshot.SecurityPosture.AsrRules);
        ViewModelHelpers.ReplaceCollection(StartupEntries, snapshot.SecurityPosture.StartupEntries);
        ViewModelHelpers.ReplaceCollection(ThirdPartyServices, snapshot.SecurityPosture.ThirdPartyServices);
        ViewModelHelpers.ReplaceCollection(ScheduledTasks, snapshot.SecurityPosture.ScheduledTasks);
        ViewModelHelpers.ReplaceCollection(NetworkListeners, snapshot.SecurityPosture.NetworkListeners);
        ViewModelHelpers.ReplaceCollection(CustomHostsEntries, snapshot.SecurityPosture.CustomHostsEntries);
        ApplySecurityFilter();
        ShowProtections(snapshot.SecurityPosture);
    }

    /// <summary>Says how much was really checked, so an empty list is never read as "everything is safe".</summary>
    private void UpdateAdvisoryTexts(SecurityPosture posture)
    {
        var found = posture.AdvisoryMatches.Count == 1 ? "1 problem found" : $"{posture.AdvisoryMatches.Count} problems found";
        if (posture.HoleCoverage is not { } coverage)
        {
            AdvisoryCatalogText = $"Apps not checked yet: the daily security list is not on this PC · {found}";
            AdvisoriesEmptyTitle = "Your apps have not been checked yet";
            AdvisoriesEmptySubtitle = "Choose Update Security List to download the daily list. The comparison happens on this PC, and nothing about your apps is sent.";
            HasUncheckedApps = false;
            IsAdvisoryResultReliable = false;
            return;
        }

        IsAdvisoryResultReliable = coverage.AppsChecked > 0 && !coverage.IsOutdated(DateTimeOffset.UtcNow);
        if (coverage.IsOutdated(DateTimeOffset.UtcNow)) found += " · This list is over a week old, so newer holes are missing. Choose Update Security List";
        var notChecked = coverage.AppsWithoutData.Concat(coverage.AppsWithUnreadableVersion).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        var windows = coverage.Windows switch
        {
            WindowsPatchState.UpToDate => " · Windows patches: none missing",
            WindowsPatchState.PatchesMissing => " · Windows patches: some missing",
            WindowsPatchState.NotInList => " · Windows patches: could not be checked, this Windows build is not in the list",
            _ => string.Empty
        };
        if (coverage.DriversChecked > 0) windows += $" · {coverage.DriversChecked} drivers checked";
        AdvisoryCatalogText = $"{coverage.AppsChecked} of {coverage.AppsTotal} apps checked against the list from {coverage.ListGeneratedUtc.ToLocalTime():MMM d, h:mm tt}{windows} · {found}";
        AdvisoriesEmptyTitle = coverage.AppsChecked == 1 ? "No known holes in the 1 app that could be checked" : $"No known holes in the {coverage.AppsChecked} apps that could be checked";
        AdvisoriesEmptySubtitle = "The comparison happens on this PC, and nothing about your apps is sent. Check Packages Online sends only package names and versions.";
        UncheckedAppsTitle = notChecked.Count == 1 ? "1 app could not be checked" : $"{notChecked.Count} apps could not be checked";
        UncheckedAppsText = "The list has no records for these yet, so LocalGuard cannot say whether they are safe. Keep them updated.\n\n" + string.Join(", ", notChecked);
        HasUncheckedApps = notChecked.Count > 0;
    }

    private void ReevaluateAdvisories(DeviceScanSnapshot snapshot)
    {
        _advisories.ApplyTo(snapshot.SecurityPosture, snapshot.SoftwareInventory, snapshot.OsInfo, snapshot.Updates);
        _db.RecordHoles(snapshot.SecurityPosture, snapshot.Coverage, DateTimeOffset.UtcNow);
        ViewModelHelpers.ReplaceCollection(AdvisoryMatches, snapshot.SecurityPosture.AdvisoryMatches);
        UpdateAdvisoryTexts(snapshot.SecurityPosture);
        ApplySecurityFilter();
    }

    partial void OnSecuritySearchQueryChanged(string value)
    {
        HasSecuritySearchQuery = !string.IsNullOrWhiteSpace(value);
        ApplySecurityFilter();
    }

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    [RelayCommand]
    private void ClearSecuritySearch() => SecuritySearchQuery = string.Empty;

    [RelayCommand]
    private void RevealCommandLocation(string? rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand)) return;
        var extracted = ExtractExecutablePath(rawCommand);
        if (string.IsNullOrWhiteSpace(extracted))
        {
            _setShellStatus("Could not locate an executable path for this entry.");
            return;
        }
        var dir = Path.GetDirectoryName(extracted);
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            _setShellStatus("Target folder does not exist on disk.");
            return;
        }
        if (!ShellLauncher.OpenLocalPath(dir, dir, mustBeDirectory: true, out var error))
        {
            _setShellStatus($"Could not open folder: {error}");
        }
    }

    private static string? ExtractExecutablePath(string rawCommand)
    {
        var trimmed = rawCommand.Trim();
        if (trimmed.StartsWith('"'))
        {
            var end = trimmed.IndexOf('"', 1);
            if (end > 1) return Environment.ExpandEnvironmentVariables(trimmed[1..end]);
        }
        var exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0) return Environment.ExpandEnvironmentVariables(trimmed[..(exeIdx + 4)]);
        return null;
    }

    private void ApplySecurityFilter()
    {
        var q = (SecuritySearchQuery ?? string.Empty).Trim();
        var prevTitle = SelectedSecurityCheck?.Title;

        ViewModelHelpers.ReplaceCollection(FilteredSecurityChecks, SecurityChecks.Where(c =>
            string.IsNullOrEmpty(q) ||
            c.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            c.PlainSummary.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            c.TechnicalDetails.Contains(q, StringComparison.OrdinalIgnoreCase)));

        SelectedSecurityCheck = !string.IsNullOrEmpty(prevTitle)
            ? FilteredSecurityChecks.FirstOrDefault(c => c.Title.Equals(prevTitle, StringComparison.Ordinal)) ?? FilteredSecurityChecks.FirstOrDefault()
            : FilteredSecurityChecks.FirstOrDefault();

        if (!HasScanned)
        {
            PostureEmptyTitle = "Not checked yet";
            PostureEmptySubtitle = "Run a local scan from the sidebar to check Firewall, SmartScreen, BitLocker, UAC, and more.";
        }
        else if (FilteredSecurityChecks.Count == 0 && !string.IsNullOrEmpty(q))
        {
            PostureEmptyTitle = $"No security checks match \"{q}\"";
            PostureEmptySubtitle = "Clear the filter to see all security controls.";
        }

        ViewModelHelpers.ReplaceCollection(FilteredAdvisoryMatches, AdvisoryMatches.Where(a =>
            string.IsNullOrEmpty(q) ||
            a.AdvisoryId.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            a.ProductName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            a.Summary.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            a.CveIds.Any(id => id.Contains(q, StringComparison.OrdinalIgnoreCase))));

        ViewModelHelpers.ReplaceCollection(FilteredClosedHoles, (_snapshot?.SecurityPosture.ClosedHoles ?? []).Where(h =>
            string.IsNullOrEmpty(q) ||
            h.ProductName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            h.CveIds.Any(id => id.Contains(q, StringComparison.OrdinalIgnoreCase))));

        ViewModelHelpers.ReplaceCollection(FilteredAsrRules, AsrRules.Where(r =>
            string.IsNullOrEmpty(q) ||
            r.RuleName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            r.Mode.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            r.RuleId.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredStartupEntries, StartupEntries.Where(s =>
            string.IsNullOrEmpty(q) ||
            s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            (s.Publisher?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
            s.Location.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            s.Command.Contains(q, StringComparison.OrdinalIgnoreCase)).OrderByDescending(s => s.IsUnusual));

        ViewModelHelpers.ReplaceCollection(FilteredExtensions, (_snapshot?.SecurityPosture.BrowserExtensions ?? []).Where(e =>
            string.IsNullOrEmpty(q) ||
            e.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            e.Browser.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            e.Id.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredThirdPartyServices, ThirdPartyServices.Where(s =>
            string.IsNullOrEmpty(q) ||
            s.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            (s.Publisher?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
            s.ImagePath.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredScheduledTasks, ScheduledTasks.Where(t =>
            string.IsNullOrEmpty(q) ||
            t.TaskName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            t.Action.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredNetworkListeners, NetworkListeners.Where(n =>
            string.IsNullOrEmpty(q) ||
            n.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            n.LocalAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            n.Port.ToString().Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredCustomHostsEntries, CustomHostsEntries.Where(h =>
            string.IsNullOrEmpty(q) || h.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredDriverFiles, (_snapshot?.SecurityPosture.KernelDrivers ?? [])
            .Where(d => string.IsNullOrEmpty(q) || d.Path.Contains(q, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(d => d.IsRunning).ThenBy(d => d.Path, StringComparer.OrdinalIgnoreCase));
    }

    [RelayCommand]
    private async Task RefreshAdvisoriesAsync()
    {
        if (!_tryAcquireBusy()) return;
        _setShellStatus("Downloading the security list...");
        try
        {
            var (ok, msg) = await _advisories.HoleFeed.RefreshAsync();
            _setShellStatus(msg);
            _db.AppendAudit(new AuditRecord
            {
                Source = "Advisories",
                Action = "RefreshSecurityList",
                Target = "LocalAdvisoryCache",
                Reason = "User updated the security list",
                Result = ok ? "Updated" : "Failed",
                Details = msg
            });

            if (ok && _snapshot is not null)
            {
                ReevaluateAdvisories(_snapshot);
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "The security list could not be refreshed", ex);
            _setShellStatus($"Advisory refresh failed: {ex.Message}");
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task RefreshOsvAdvisoriesAsync()
    {
        if (_snapshot is null)
        {
            _setShellStatus("Run a device scan first so packages are discovered.");
            return;
        }

        if (!_tryAcquireBusy()) return;
        _setShellStatus("Checking open-source package advisories...");
        try
        {
            var (ok, count, msg) = await _advisories.RefreshOsvAdvisoriesAsync(_snapshot.SoftwareInventory);
            _setShellStatus(msg);
            _db.AppendAudit(new AuditRecord
            {
                Source = "Advisories",
                Action = "RefreshOsv",
                Target = "OsvLocalCache",
                Reason = "User refreshed local OSV ecosystem advisories",
                Result = ok ? $"{count} match(es)" : "Failed",
                Details = msg
            });

            if (ok)
            {
                ReevaluateAdvisories(_snapshot);
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "osv.dev could not be asked", ex);
            _setShellStatus($"OSV refresh failed: {ex.Message}");
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task RunSecurityActionAsync(SecurityCheckResult? check)
    {
        if (check?.SuggestedBrokerAction is null) return;
        if (check.ProtectionId is { } protection)
        {
            await TurnOnAsync(protection, check.CurrentValue);
            return;
        }

        try
        {
            await _runBroker(check.SuggestedBrokerAction.Value, null, null, $"Security action: {check.Title}");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "A security action failed", ex);
            _setShellStatus($"Security action failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private Task<bool> RunDefenderQuickScanAsync() =>
        _runBroker(BrokerActionId.DefenderQuickScan, null, null, "User requested Microsoft Defender Malware Scan");

    [RelayCommand]
    private Task<bool> RunDefenderUpdateSignaturesAsync() =>
        _runBroker(BrokerActionId.DefenderUpdateSignatures, null, null, "Update Microsoft Defender security intelligence definitions");

    [RelayCommand]
    private Task<bool> RunPrivilegedTpmProbeAsync() =>
        _runBroker(BrokerActionId.CollectPrivilegedHardwareProbe, null, null, "Collect elevated TPM specs, Exploit Protection, and disk SMART");

    [RelayCommand]
    private Task<bool> EnableCoreAsrAuditAsync() =>
        _runBroker(BrokerActionId.EnableCoreDefenderAsrAudit, null, null, "Enable 8 core Microsoft Defender Attack Surface Reduction rules in Audit mode");
}
