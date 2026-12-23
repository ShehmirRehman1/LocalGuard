using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public sealed partial class ActivityViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;
    private readonly Action<string> _setShellStatus;
    private readonly Func<bool> _getAnonymizeAiExports;
    private readonly Func<string, Task<bool>> _copyToClipboard;
    private readonly Action<string, ToastSeverity>? _onNotify;

    private DeviceScanSnapshot? _snapshot;
    private SnapshotDiff? _latestDiff;

    [ObservableProperty] private string _diffSummaryText = "Run two scans to compare what changed on this PC over time.";
    [ObservableProperty] private string _reportsDirectoryPath = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "reports");
    [ObservableProperty] private string _auditSearchQuery = string.Empty;
    [ObservableProperty] private bool _hasAuditSearchQuery;
    [ObservableProperty] private string _activeSubView = "Diff";
    [ObservableProperty] private bool _hasAnyDiffChanges;
    [ObservableProperty] private string _diffEmptyHeadline = "No changes yet";
    [ObservableProperty] private DeviceScanSnapshot? _selectedHistorySnapshot;
    [ObservableProperty] private bool _canCompareSelectedSnapshot;

    public ObservableCollection<InstalledApplication> DiffAddedApps { get; } = [];
    public ObservableCollection<InstalledApplication> DiffRemovedApps { get; } = [];
    public ObservableCollection<VersionChange> DiffUpdatedApps { get; } = [];
    public ObservableCollection<DiagnosticFinding> DiffNewFindings { get; } = [];
    public ObservableCollection<DiagnosticFinding> DiffResolvedFindings { get; } = [];
    public ObservableCollection<AuditRecord> AuditEvents { get; } = [];
    public ObservableCollection<AuditRecord> FilteredAuditEvents { get; } = [];
    public ObservableCollection<DeviceScanSnapshot> ScanHistory { get; } = [];

    public ActivityViewModel(
        LocalGuardDb db,
        ILocalGuardLogger logger,
        Action<string> setShellStatus,
        Func<bool>? getAnonymizeAiExports = null,
        Func<string, Task<bool>>? copyToClipboard = null,
        Action<string, ToastSeverity>? onNotify = null)
    {
        _db = db;
        _logger = logger;
        _setShellStatus = setShellStatus;
        _getAnonymizeAiExports = getAnonymizeAiExports ?? (() => true);
        _copyToClipboard = copyToClipboard ?? (_ => Task.FromResult(true));
        _onNotify = onNotify;
        Directory.CreateDirectory(ReportsDirectoryPath);
    }

    partial void OnSelectedHistorySnapshotChanged(DeviceScanSnapshot? value)
    {
        CanCompareSelectedSnapshot = value is not null && _snapshot is not null && value.TimestampUtc != _snapshot.TimestampUtc;
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot, SnapshotDiff? diff)
    {
        _snapshot = snapshot;
        _latestDiff = diff;
        ApplyDiff(diff);
        ReloadHistoryAndAudit();
    }

    private void ApplyDiff(SnapshotDiff? diff)
    {
        if (diff is not null)
        {
            var changeTotal = diff.AddedApplications.Count + diff.RemovedApplications.Count +
                              diff.UpdatedApplications.Count + diff.NewFindings.Count +
                              diff.ResolvedFindings.Count;
            HasAnyDiffChanges = changeTotal > 0;
            DiffEmptyHeadline = changeTotal == 0
                ? "No changes since the previous scan"
                : $"{changeTotal} change(s) since {diff.PreviousTimestampUtc.ToLocalTime():MMM d, h:mm tt}";
            DiffSummaryText = changeTotal == 0
                ? $"Compared to {diff.PreviousTimestampUtc.ToLocalTime():MMM d, h:mm tt} · Apps and findings match."
                : $"+{diff.AddedApplications.Count} added · {diff.UpdatedApplications.Count} updated · -{diff.RemovedApplications.Count} removed · {diff.NewFindings.Count} new findings · {diff.ResolvedFindings.Count} resolved";
            ViewModelHelpers.ReplaceCollection(DiffAddedApps, diff.AddedApplications);
            ViewModelHelpers.ReplaceCollection(DiffRemovedApps, diff.RemovedApplications);
            ViewModelHelpers.ReplaceCollection(DiffUpdatedApps, diff.UpdatedApplications);
            ViewModelHelpers.ReplaceCollection(DiffNewFindings, diff.NewFindings);
            ViewModelHelpers.ReplaceCollection(DiffResolvedFindings, diff.ResolvedFindings);
        }
        else
        {
            HasAnyDiffChanges = false;
            DiffEmptyHeadline = "Run two scans to inspect changes";
            DiffSummaryText = "Once you have two saved checks, LocalGuard compares installed apps and findings here.";
            DiffAddedApps.Clear();
            DiffRemovedApps.Clear();
            DiffUpdatedApps.Clear();
            DiffNewFindings.Clear();
            DiffResolvedFindings.Clear();
        }
    }

    public void ReloadHistoryAndAudit()
    {
        var history = _db.GetRecentSnapshots(20);
        ViewModelHelpers.ReplaceCollection(ScanHistory, history);
        SelectedHistorySnapshot ??= history.FirstOrDefault();
        CanCompareSelectedSnapshot = SelectedHistorySnapshot is not null && _snapshot is not null && SelectedHistorySnapshot.TimestampUtc != _snapshot.TimestampUtc;
        ViewModelHelpers.ReplaceCollection(AuditEvents, _db.GetRecentAuditEvents(150));
        ApplyAuditFilter();
    }

    [RelayCommand]
    private void CompareSelectedSnapshotWithLatest()
    {
        if (SelectedHistorySnapshot is null || _snapshot is null)
        {
            Notify("Select an earlier scan snapshot to compare.", ToastSeverity.Info);
            return;
        }
        var diff = SnapshotDiffService.Compare(SelectedHistorySnapshot, _snapshot);
        _latestDiff = diff;
        ApplyDiff(diff);
        ActiveSubView = "Diff";
        Notify($"Comparing {SelectedHistorySnapshot.TimestampUtc.ToLocalTime():MMM d, h:mm tt} to latest scan.", ToastSeverity.Info);
    }

    partial void OnAuditSearchQueryChanged(string value)
    {
        HasAuditSearchQuery = !string.IsNullOrWhiteSpace(value);
        ApplyAuditFilter();
    }

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    [RelayCommand]
    private void ClearAuditSearch() => AuditSearchQuery = string.Empty;

    private void ApplyAuditFilter()
    {
        var q = (AuditSearchQuery ?? string.Empty).Trim();
        ViewModelHelpers.ReplaceCollection(FilteredAuditEvents, AuditEvents.Where(a =>
            string.IsNullOrEmpty(q) ||
            a.Action.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            a.Target.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            a.Result.Contains(q, StringComparison.OrdinalIgnoreCase)));
    }

    [RelayCommand]
    public async Task CopyAiBriefAsync()
    {
        if (_snapshot is null)
        {
            Notify("Run a local scan first before copying an AI Brief.", ToastSeverity.Info);
            return;
        }
        try
        {
            var anonymize = _getAnonymizeAiExports();
            var prompt = ReportExporter.ExportAiBriefPrompt(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, anonymize);
            var copied = await _copyToClipboard(prompt);
            if (!copied)
            {
                Notify("Could not copy AI Brief to the clipboard.", ToastSeverity.Error);
                return;
            }
            RecordExportAudit("CopyAiBrief", anonymize ? "clipboard:anonymized" : "clipboard:secrets-redacted", emitToast: false);
            Notify(anonymize
                ? "AI Brief copied (personal details anonymized)."
                : "AI Brief copied (secrets redacted).", ToastSeverity.Success);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Copy AI Brief failed", ex);
            Notify("Could not copy AI Brief to the clipboard.", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportAiBriefJsonAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            var anonymize = _getAnonymizeAiExports();
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-ai-brief-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.json");
            await File.WriteAllTextAsync(path, ReportExporter.ExportAiBriefJson(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, anonymize));
            RecordExportAudit("ExportAiBriefJson", path, emitToast: true);
            OpenPath(ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "AI Brief JSON export failed", ex);
            Notify($"AI Brief JSON export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    public async Task ExportHtmlReportAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            var anonymize = _getAnonymizeAiExports();
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-report-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.html");
            await File.WriteAllTextAsync(path, ReportExporter.ExportHtml(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, anonymize));
            RecordExportAudit("ExportHtmlReport", path, emitToast: true);
            OpenPath(path);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "HTML export failed", ex);
            Notify($"HTML export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportJsonReportAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            var anonymize = _getAnonymizeAiExports();
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-diagnostic-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.json");
            await File.WriteAllTextAsync(path, ReportExporter.ExportFullDiagnosticJson(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, anonymize));
            RecordExportAudit("ExportFullDiagnosticJson", path, emitToast: true);
            OpenPath(ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "JSON export failed", ex);
            Notify($"JSON export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportCsvInventoryAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-inventory-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.csv");
            await File.WriteAllTextAsync(path, ReportExporter.ExportCsvInventory(_snapshot, _getAnonymizeAiExports()));
            RecordExportAudit("ExportCsvInventory", path, emitToast: true);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "CSV export failed", ex);
            Notify($"CSV export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportMarkdownReportAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-summary-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.md");
            await File.WriteAllTextAsync(path, ReportExporter.ExportMarkdownSummary(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, _getAnonymizeAiExports()));
            RecordExportAudit("ExportMarkdownSummary", path, emitToast: true);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Markdown export failed", ex);
            Notify($"Markdown export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportPlainTextReportAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-report-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.txt");
            await File.WriteAllTextAsync(path, ReportExporter.ExportPlainText(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, _getAnonymizeAiExports()));
            RecordExportAudit("ExportPlainTextReport", path, emitToast: true);
            OpenPath(path);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Plain-text export failed", ex);
            Notify($"Plain-text export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private async Task ExportPdfReportAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-report-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.pdf");
            var pdfBytes = ReportExporter.ExportPdfBytes(_snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, _getAnonymizeAiExports());
            await File.WriteAllBytesAsync(path, pdfBytes);
            RecordExportAudit("ExportPdfReport", path, emitToast: true);
            OpenPath(path);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "PDF export failed", ex);
            Notify($"PDF export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    public void ExportSupportBundle()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-bundle-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.zip");
            ReportExporter.ExportSupportBundleZip(path, _snapshot, AuditEvents.ToList(), _latestDiff, _snapshot.TrendReport, _logger, _getAnonymizeAiExports());
            RecordExportAudit("ExportSupportBundleZip", path, emitToast: true);
            OpenPath(ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Support bundle export failed", ex);
            Notify($"Support bundle export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    public async Task ExportManifestAsync()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            var path = Path.Combine(ReportsDirectoryPath, $"localguard-manifest-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.json");
            await File.WriteAllTextAsync(path, ReportExporter.ExportManifest(_snapshot));
            RecordExportAudit("ExportManifest", path, emitToast: true);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Manifest export failed", ex);
            Notify($"Manifest export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private void OpenReportsFolder()
    {
        try
        {
            Directory.CreateDirectory(ReportsDirectoryPath);
            OpenPath(ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            Notify($"Could not open reports folder: {ex.Message}", ToastSeverity.Error);
        }
    }

    private void RecordExportAudit(string action, string path, bool emitToast)
    {
        _db.AppendAudit(new AuditRecord
        {
            Source = "Reports",
            Action = action,
            Target = path,
            Reason = "User exported report",
            Result = "Succeeded",
            VerificationStatus = "Verified"
        });
        ReloadHistoryAndAudit();
        _setShellStatus($"Saved: {path}");
        if (emitToast)
        {
            Notify($"Saved {Path.GetFileName(path)}", ToastSeverity.Success);
        }
    }

    private void OpenPath(string path)
    {
        if (!ShellLauncher.OpenLocalPath(path, ReportsDirectoryPath, Directory.Exists(path), out var error))
        {
            Notify($"Saved file, but could not open viewer: {error}", ToastSeverity.Warning);
        }
    }

    private void Notify(string message, ToastSeverity severity)
    {
        if (_onNotify is not null)
            _onNotify(message, severity);
        else
            _setShellStatus(message);
    }
}
