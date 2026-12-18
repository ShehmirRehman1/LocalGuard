using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public sealed partial class SecurityViewModel : ObservableObject
{
    private readonly LocalAdvisoryService _advisories;
    private readonly LocalGuardDb _db;
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private bool _hasScanned;
    [ObservableProperty] private string _advisoryCatalogText = "Offline vulnerability database ready";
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
    public ObservableCollection<AsrRuleStatus> AsrRules { get; } = [];
    public ObservableCollection<AsrRuleStatus> FilteredAsrRules { get; } = [];
    public ObservableCollection<StartupEntry> StartupEntries { get; } = [];
    public ObservableCollection<StartupEntry> FilteredStartupEntries { get; } = [];
    public ObservableCollection<ServiceSecurityEntry> ThirdPartyServices { get; } = [];
    public ObservableCollection<ServiceSecurityEntry> FilteredThirdPartyServices { get; } = [];
    public ObservableCollection<ScheduledTaskEntry> ScheduledTasks { get; } = [];
    public ObservableCollection<ScheduledTaskEntry> FilteredScheduledTasks { get; } = [];
    public ObservableCollection<NetworkListenerEntry> NetworkListeners { get; } = [];
    public ObservableCollection<NetworkListenerEntry> FilteredNetworkListeners { get; } = [];
    public ObservableCollection<string> CustomHostsSample { get; } = [];
    public ObservableCollection<string> FilteredCustomHostsSample { get; } = [];

    public SecurityViewModel(
        LocalAdvisoryService advisories,
        LocalGuardDb db,
        Func<BrokerActionId, string?, string, Task> runBroker,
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
    }

    partial void OnActiveSubViewChanged(string value)
    {
        SearchPlaceholder = value switch
        {
            "Advisories" => "Filter advisories or products…",
            "Asr" => "Filter protection rules…",
            "Persistence" => "Filter startup, services, ports…",
            _ => "Filter security checks…"
        };
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        _snapshot = snapshot;
        HasScanned = true;
        AdvisoryCatalogText = snapshot.SecurityPosture.AdvisoryCatalogUpdatedUtc.HasValue
            ? $"Known-exploits catalog updated {snapshot.SecurityPosture.AdvisoryCatalogUpdatedUtc.Value.ToLocalTime():MMM d, h:mm tt} · {snapshot.SecurityPosture.AdvisoryMatches.Count} match(es)"
            : $"Built-in vulnerability baseline · {snapshot.SecurityPosture.AdvisoryMatches.Count} match(es)";
        ExploitProtectionText = string.IsNullOrWhiteSpace(snapshot.SecurityPosture.ExploitProtectionSummary)
            ? "Standard Windows exploit protection active"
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
        ViewModelHelpers.ReplaceCollection(CustomHostsSample, snapshot.SecurityPosture.CustomHostsSample);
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
            a.Summary.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredAsrRules, AsrRules.Where(r =>
            string.IsNullOrEmpty(q) ||
            r.RuleName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            r.Mode.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            r.RuleId.Contains(q, StringComparison.OrdinalIgnoreCase)));

        ViewModelHelpers.ReplaceCollection(FilteredStartupEntries, StartupEntries.Where(s =>
            string.IsNullOrEmpty(q) ||
            s.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            (s.Publisher?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
            s.Command.Contains(q, StringComparison.OrdinalIgnoreCase)));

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

        ViewModelHelpers.ReplaceCollection(FilteredCustomHostsSample, CustomHostsSample.Where(h =>
            string.IsNullOrEmpty(q) || h.Contains(q, StringComparison.OrdinalIgnoreCase)));
    }

    [RelayCommand]
    private async Task RefreshAdvisoriesAsync()
    {
        if (!_tryAcquireBusy()) return;
        _setShellStatus("Updating known-exploits catalog locally...");
        try
        {
            var (ok, count, msg) = await _advisories.RefreshCisaKevAsync();
            _setShellStatus(msg);
            _db.AppendAudit(new AuditRecord
            {
                Source = "Advisories",
                Action = "RefreshCisaKev",
                Target = "LocalAdvisoryCache",
                Reason = "User refreshed local CISA KEV catalog",
                Result = ok ? $"Cached {count} advisories" : "Failed",
                Details = msg
            });

            if (ok && _snapshot is not null)
            {
                var (matches, updated) = _advisories.EvaluateAdvisories(_snapshot.SoftwareInventory, _snapshot.OsInfo);
                _snapshot.SecurityPosture.AdvisoryMatches = matches;
                _snapshot.SecurityPosture.AdvisoryCatalogUpdatedUtc = updated;
                ViewModelHelpers.ReplaceCollection(AdvisoryMatches, matches);
                AdvisoryCatalogText = updated.HasValue
                    ? $"Known-exploits catalog updated {updated.Value.ToLocalTime():MMM d, h:mm tt} · {matches.Count} match(es)"
                    : "Built-in vulnerability baseline";
                ApplySecurityFilter();
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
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
                var (matches, updated) = _advisories.EvaluateAdvisories(_snapshot.SoftwareInventory, _snapshot.OsInfo);
                _snapshot.SecurityPosture.AdvisoryMatches = matches;
                _snapshot.SecurityPosture.AdvisoryCatalogUpdatedUtc = updated;
                ViewModelHelpers.ReplaceCollection(AdvisoryMatches, matches);
                AdvisoryCatalogText = updated.HasValue
                    ? $"Vulnerability cache updated {updated.Value.ToLocalTime():MMM d, h:mm tt} · {matches.Count} match(es)"
                    : "Built-in vulnerability baseline";
                ApplySecurityFilter();
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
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
        try
        {
            await _runBroker(check.SuggestedBrokerAction.Value, null, $"Security action: {check.Title}");
        }
        catch (Exception ex)
        {
            _setShellStatus($"Security action failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private Task RunDefenderQuickScanAsync() =>
        _runBroker(BrokerActionId.DefenderQuickScan, null, "User requested Microsoft Defender Malware Scan");

    [RelayCommand]
    private Task RunDefenderUpdateSignaturesAsync() =>
        _runBroker(BrokerActionId.DefenderUpdateSignatures, null, "Update Microsoft Defender security intelligence definitions");

    [RelayCommand]
    private Task RunPrivilegedTpmProbeAsync() =>
        _runBroker(BrokerActionId.CollectPrivilegedHardwareProbe, null, "Collect elevated TPM specs, Exploit Protection, and disk SMART");

    [RelayCommand]
    private Task EnableCoreAsrAuditAsync() =>
        _runBroker(BrokerActionId.EnableCoreDefenderAsrAudit, null, "Enable 8 core Microsoft Defender Attack Surface Reduction rules in Audit mode");
}
