using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.ViewModels;

public sealed class AttentionListItem
{
    public DiagnosticFinding Finding { get; init; } = new();
    public string DisplayTitle { get; init; } = string.Empty;
    public string DisplaySubtitle { get; init; } = string.Empty;
}

public sealed partial class OverviewViewModel : ObservableObject
{
    private const string DuplicatePrefix = "Multiple managers or conflicting installs for ";

    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly Func<Task> _cleanCaches;
    private readonly Action<string>? _navigate;
    private readonly Action? _runQuickScan;
    private readonly Action<string, string?>? _navigateSubView;

    [ObservableProperty] private bool _hasScanned;
    [ObservableProperty] private bool _isTechnicalMode;
    [ObservableProperty] private HealthStatus _overallStatus = HealthStatus.Unknown;
    [ObservableProperty] private int _healthScore;
    [ObservableProperty] private string _healthRingText = "—";
    [ObservableProperty] private double _healthScoreSweepAngle;
    [ObservableProperty] private string _heroHeadlineText = "Check your PC's health";
    [ObservableProperty] private string _heroSubtitleText = "Run a local scan to inspect security posture, updates, storage, and startup health.";
    [ObservableProperty] private string _primaryActionLabel = "Scan This PC";
    [ObservableProperty] private string _primaryActionSection = string.Empty;
    [ObservableProperty] private string _primaryActionMode = "Scan";

    [ObservableProperty] private string _updatesCountText = "—";
    [ObservableProperty] private string _updatesUnitText = "not checked";
    [ObservableProperty] private string _updatesBreakdownText = "Run a scan to check";

    [ObservableProperty] private string _securityPassText = "—";
    [ObservableProperty] private string _securityTotalUnitText = "not checked";
    [ObservableProperty] private double _securityPassCount;
    [ObservableProperty] private double _securityTotalCount = 1;

    [ObservableProperty] private string _cacheSizeNumberText = "—";
    [ObservableProperty] private string _cacheSizeUnitText = string.Empty;
    [ObservableProperty] private string _cacheCaptionText = "Not analyzed yet";

    [ObservableProperty] private string _systemStateTitle = "Not checked";
    [ObservableProperty] private string _systemUptimeCaption = "Run a scan to check";

    [ObservableProperty] private bool _pendingRebootVisible;
    [ObservableProperty] private string _pendingRebootSummaryText = string.Empty;
    [ObservableProperty] private bool _hasTrends;
    [ObservableProperty] private string _trendSummaryText = string.Empty;

    [ObservableProperty] private DiagnosticFinding? _selectedFinding;
    [ObservableProperty] private AttentionListItem? _selectedAttentionItem;
    [ObservableProperty] private string _selectedFindingActionLabel = string.Empty;
    [ObservableProperty] private bool _selectedFindingHasAction;
    [ObservableProperty] private string _selectedFindingTargetSection = string.Empty;
    [ObservableProperty] private string? _selectedFindingTargetSubView;
    [ObservableProperty] private bool _showAllFindings;
    [ObservableProperty] private bool _hasMoreFindings;
    [ObservableProperty] private string _findingsToggleLabel = "Show all";
    [ObservableProperty] private string _coverageHeadlineText = string.Empty;
    [ObservableProperty] private string _coverageDetailText = string.Empty;
    [ObservableProperty] private bool _isCoverageIncomplete;
    [ObservableProperty] private string _attentionEmptyTitle = "Not checked yet";
    [ObservableProperty] private string _attentionEmptySubtitle = "Run a local scan to inspect security, duplicates, PATH, and storage health.";

    public ObservableCollection<DiagnosticFinding> Findings { get; } = [];
    public ObservableCollection<DiagnosticFinding> VisibleFindings { get; } = [];
    public ObservableCollection<AttentionListItem> VisibleAttentionItems { get; } = [];

    /// <summary>Checks without a full answer, with the reason.</summary>
    public ObservableCollection<CheckRecord> CoverageGaps { get; } = [];
    public ObservableCollection<TrendIndicator> TrendIndicators { get; } = [];

    public OverviewViewModel(
        Func<BrokerActionId, string?, string, Task> runBroker,
        Func<Task> cleanCaches,
        Action<string>? navigate = null,
        Action? onRunQuickScan = null,
        Action<string, string?>? onNavigateSubView = null)
    {
        _runBroker = runBroker;
        _cleanCaches = cleanCaches;
        _navigate = navigate;
        _runQuickScan = onRunQuickScan;
        _navigateSubView = onNavigateSubView;
    }

    partial void OnSelectedAttentionItemChanged(AttentionListItem? value)
    {
        if (value is not null && !ReferenceEquals(SelectedFinding, value.Finding))
        {
            SelectedFinding = value.Finding;
        }
    }

    partial void OnSelectedFindingChanged(DiagnosticFinding? value) => UpdateSelectedFindingAction(value);

    private void UpdateSelectedFindingAction(DiagnosticFinding? finding)
    {
        if (finding is null)
        {
            SelectedFindingHasAction = false;
            SelectedFindingActionLabel = string.Empty;
            SelectedFindingTargetSection = string.Empty;
            SelectedFindingTargetSubView = null;
            return;
        }

        if (finding.SuggestedBrokerAction is not null)
        {
            var spec = ActionConfirmationSpec.FromBrokerAction(finding.SuggestedBrokerAction.Value, finding.SuggestedTargetId, finding.Title);
            SelectedFindingActionLabel = spec.ConfirmVerb;
            SelectedFindingHasAction = true;
            SelectedFindingTargetSection = string.Empty;
            SelectedFindingTargetSubView = null;
            return;
        }

        var descriptor = LocalGuardActionCatalog.ResolveForFinding(finding);
        switch (descriptor.ActionId)
        {
            case "PinOrResolveOverlap":
                SelectedFindingActionLabel = "Resolve Duplicate →";
                SelectedFindingTargetSection = "Applications";
                SelectedFindingTargetSubView = "Overlaps";
                SelectedFindingHasAction = true;
                break;
            case "CleanUserPath":
                SelectedFindingActionLabel = "Open PATH Repair →";
                SelectedFindingTargetSection = "Diagnostics";
                SelectedFindingTargetSubView = "Path";
                SelectedFindingHasAction = true;
                break;
            case "CleanSafeCaches":
                SelectedFindingActionLabel = "Open Cache Cleanup →";
                SelectedFindingTargetSection = "Diagnostics";
                SelectedFindingTargetSubView = "Cache";
                SelectedFindingHasAction = true;
                break;
            case "ApplyBalancedUpdates":
                SelectedFindingActionLabel = "Review Updates →";
                SelectedFindingTargetSection = "Updates";
                SelectedFindingTargetSubView = "Pending";
                SelectedFindingHasAction = true;
                break;
            case "ReviewSecurityPosture":
                SelectedFindingActionLabel = "Review in Security →";
                SelectedFindingTargetSection = "Security";
                SelectedFindingTargetSubView = "Posture";
                SelectedFindingHasAction = true;
                break;
            default:
                SelectedFindingHasAction = false;
                SelectedFindingActionLabel = string.Empty;
                SelectedFindingTargetSection = string.Empty;
                SelectedFindingTargetSubView = null;
                break;
        }
    }

    private void ShowCoverage(ScanCoverage coverage)
    {
        CoverageHeadlineText = coverage.Headline;
        CoverageDetailText = coverage.IsComplete ? "The full report lists every check." : "Open this to see which ones and why. They are not part of the score.";
        IsCoverageIncomplete = !coverage.IsComplete;
        ViewModelHelpers.ReplaceCollection(CoverageGaps, coverage.Gaps);
        AttentionEmptyTitle = coverage.IsComplete ? "No issues need attention" : "No issues in what could be checked";
        AttentionEmptySubtitle = coverage.IsComplete ? "Every check finished and found nothing to do." : coverage.Headline;
    }

    [RelayCommand]
    private void NavigateToSection(string? section)
    {
        if (!string.IsNullOrWhiteSpace(section))
        {
            _navigate?.Invoke(section);
        }
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        HasScanned = true;
        OverallStatus = snapshot.OverallStatus;
        HeroHeadlineText = snapshot.OverallStatus switch
        {
            HealthStatus.Healthy => snapshot.Coverage.IsComplete ? "Everything looks good" : "No problem found in what was checked",
            HealthStatus.AttentionRequired => "A few items need attention",
            HealthStatus.Critical => "Action required on this PC",
            _ => "Too little could be checked to judge this PC"
        };

        var healthySec = snapshot.SecurityPosture.Checks.Count(c => c.Status == HealthStatus.Healthy);
        var totalSec = snapshot.SecurityPosture.Checks.Count;
        var pendingCount = snapshot.Updates.PendingUpdates.Count;
        var osPendingCount = DeviceReportBuilder.CountOsUpdates(snapshot);
        var appPendingCount = Math.Max(0, pendingCount - osPendingCount);
        var cacheMb = snapshot.Diagnostics.TotalReclaimableCacheMb;

        var score = DeviceReportBuilder.ComputeHealthScore(snapshot);
        HealthScore = score;
        HealthRingText = score.ToString();
        HealthScoreSweepAngle = score * 3.6;

        UpdatesCountText = snapshot.Updates.OnlineChecksPerformed || pendingCount > 0
            ? pendingCount.ToString()
            : "—";
        UpdatesUnitText = pendingCount > 0
            ? "available"
            : !snapshot.Updates.OnlineChecksPerformed ? "offline"
            : snapshot.Updates.FailedChecks.Count > 0 ? "found" : "up to date";
        UpdatesBreakdownText = pendingCount > 0
            ? $"{osPendingCount} Windows · {appPendingCount} apps"
            : !snapshot.Updates.OnlineChecksPerformed ? "Click to check online"
            : snapshot.Updates.FailedChecks.Count > 0 ? $"{snapshot.Updates.FailedChecks.Count} check(s) did not finish" : "All checked sources current";

        SecurityPassText = totalSec > 0 ? healthySec.ToString() : "—";
        SecurityTotalUnitText = totalSec > 0 ? $"/ {totalSec} passed" : "not checked";
        SecurityPassCount = healthySec;
        SecurityTotalCount = Math.Max(1, totalSec);

        CacheSizeNumberText = cacheMb >= 1024 ? $"{cacheMb / 1024.0:F1}" : $"{cacheMb:F0}";
        CacheSizeUnitText = cacheMb >= 1024 ? "GB" : "MB";
        var isCacheKnown = snapshot.Coverage.WhyUnknown("Diagnostics.CacheFootprints") is null;
        CacheCaptionText = !isCacheKnown ? "Some folders could not be measured" : cacheMb > 0 ? "Safe to clear anytime" : "No safe cache clutter";

        SystemStateTitle = snapshot.OsInfo.PendingReboot switch { true => "Restart pending", false => "No restart waiting", null => "Restart state unknown" };

        if (pendingCount > 0)
        {
            PrimaryActionLabel = $"Review {pendingCount} Updates";
            PrimaryActionSection = "Updates";
            PrimaryActionMode = "Navigate";
        }
        else if (totalSec > 0 && healthySec < totalSec)
        {
            PrimaryActionLabel = "Review Security";
            PrimaryActionSection = "Security";
            PrimaryActionMode = "Navigate";
        }
        else
        {
            PrimaryActionLabel = "Create Restore Point";
            PrimaryActionSection = string.Empty;
            PrimaryActionMode = "RestorePoint";
        }

        var shortUptime = snapshot.OsInfo.Uptime is { } up
            ? up.TotalDays >= 1 ? $"Up {(int)up.TotalDays}d {up.Hours}h" : $"Up {up.Hours}h {up.Minutes}m"
            : "Uptime unavailable";
        SystemUptimeCaption = shortUptime;

        PendingRebootVisible = snapshot.OsInfo.PendingReboot == true;
        PendingRebootSummaryText = PendingRebootVisible
            ? "Windows has updates waiting for a restart. Restarting clears file locks before installing more updates."
            : string.Empty;

        HeroSubtitleText = PendingRebootVisible
            ? $"{snapshot.OsInfo.Edition} · {shortUptime} · Restart recommended"
            : $"{snapshot.OsInfo.Edition} · {shortUptime}";

        TrendSummaryText = snapshot.TrendReport.Summary;
        ViewModelHelpers.ReplaceCollection(TrendIndicators, snapshot.TrendReport.Indicators);
        HasTrends = TrendIndicators.Count > 0;

        ShowCoverage(snapshot.Coverage);

        var selectedTitle = SelectedFinding?.Title;
        ViewModelHelpers.ReplaceCollection(Findings, snapshot.Findings);
        RefreshVisibleFindings();
        var match = !string.IsNullOrEmpty(selectedTitle)
            ? VisibleAttentionItems.FirstOrDefault(a => a.Finding.Title.Equals(selectedTitle, StringComparison.Ordinal))
            : null;
        SelectedAttentionItem = match ?? VisibleAttentionItems.FirstOrDefault();
        SelectedFinding = SelectedAttentionItem?.Finding ?? Findings.FirstOrDefault();
    }

    partial void OnShowAllFindingsChanged(bool value) => RefreshVisibleFindings();

    private void RefreshVisibleFindings()
    {
        const int defaultCount = 5;
        var remaining = Math.Max(0, Findings.Count - defaultCount);
        HasMoreFindings = Findings.Count > defaultCount;
        FindingsToggleLabel = ShowAllFindings
            ? $"Show top {defaultCount} issues"
            : $"Show all {Findings.Count} issues ({remaining} more)";
        var slice = (ShowAllFindings ? Findings : Findings.Take(defaultCount)).ToList();
        ViewModelHelpers.ReplaceCollection(VisibleFindings, slice);

        var items = slice.Select(ToAttentionItem).ToList();
        ViewModelHelpers.ReplaceCollection(VisibleAttentionItems, items);
    }

    private static AttentionListItem ToAttentionItem(DiagnosticFinding finding)
    {
        if (finding.Title.StartsWith(DuplicatePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var subject = finding.Title[DuplicatePrefix.Length..].Trim();
            var managersIndex = finding.PlainSummary.IndexOf('(', StringComparison.Ordinal);
            var endIndex = managersIndex >= 0 ? finding.PlainSummary.IndexOf(')', managersIndex) : -1;
            var rawManagers = managersIndex >= 0 && endIndex > managersIndex
                ? finding.PlainSummary[(managersIndex + 1)..endIndex].Trim()
                : string.Empty;
            if (rawManagers.StartsWith("such as ", StringComparison.OrdinalIgnoreCase))
            {
                rawManagers = rawManagers["such as ".Length..].Trim();
            }
            var subtitle = !string.IsNullOrWhiteSpace(rawManagers)
                ? $"Duplicate install · {rawManagers}"
                : "Conflicting duplicate installation";
            return new AttentionListItem
            {
                Finding = finding,
                DisplayTitle = subject,
                DisplaySubtitle = subtitle
            };
        }

        return new AttentionListItem
        {
            Finding = finding,
            DisplayTitle = finding.Title,
            DisplaySubtitle = finding.PlainSummary
        };
    }

    [RelayCommand]
    private void ToggleShowAllFindings() => ShowAllFindings = !ShowAllFindings;

    [RelayCommand]
    private void SelectFinding(DiagnosticFinding? finding) => SelectedFinding = finding;

    [RelayCommand]
    private void ClearSelectedFinding() => SelectedFinding = null;

    [RelayCommand]
    private Task ExecutePrimaryHeroActionAsync()
    {
        if (PrimaryActionMode == "Scan" && _runQuickScan is not null)
        {
            _runQuickScan();
            return Task.CompletedTask;
        }
        if (!string.IsNullOrWhiteSpace(PrimaryActionSection))
        {
            _navigate?.Invoke(PrimaryActionSection);
            return Task.CompletedTask;
        }
        return RunCreateRestorePointAsync();
    }

    [RelayCommand]
    private Task RunCreateRestorePointAsync() =>
        _runBroker(BrokerActionId.CreateRestorePoint, null, "Create System Restore point");

    [RelayCommand]
    private Task CleanSafeCachesAsync() => _cleanCaches();

    [RelayCommand]
    private async Task RunFindingActionAsync(DiagnosticFinding? finding)
    {
        if (finding is null) return;
        if (finding.SuggestedBrokerAction is not null)
        {
            try
            {
                await _runBroker(finding.SuggestedBrokerAction.Value, finding.SuggestedTargetId, $"Remediation for: {finding.Title}");
            }
            catch (Exception)
            {
                // Quiet: MainViewModel has already logged it and told the person
            }
            return;
        }

        UpdateSelectedFindingAction(finding);
        if (!string.IsNullOrWhiteSpace(SelectedFindingTargetSection))
        {
            if (_navigateSubView is not null)
                _navigateSubView(SelectedFindingTargetSection, SelectedFindingTargetSubView);
            else
                _navigate?.Invoke(SelectedFindingTargetSection);
        }
    }
}
