using System.Collections.ObjectModel;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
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
    public ChecksViewModel Checks { get; } = new();
    public LogViewModel Log { get; }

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
        Log = new LogViewModel(logger, Notify);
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
        Checks.Show(snapshot);
        ReloadHistoryAndAudit();
    }

    partial void OnActiveSubViewChanged(string value)
    {
        if (value == "Log") Log.ReloadCommand.Execute(null);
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
            var gaps = diff.NotComparable.Count > 0 ? $" Cannot be compared: {string.Join(" ", diff.NotComparable)}" : string.Empty;
            DiffSummaryText = (changeTotal == 0
                ? $"Compared to {diff.PreviousTimestampUtc.ToLocalTime():MMM d, h:mm tt} · {(gaps.Length == 0 ? "Apps and findings match." : "No change in what could be compared.")}"
                : $"+{diff.AddedApplications.Count} added · {diff.UpdatedApplications.Count} updated · -{diff.RemovedApplications.Count} removed · {diff.NewFindings.Count} new findings · {diff.ResolvedFindings.Count} resolved") + gaps;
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
            var data = CreateReportData(_snapshot);
            if (!await _copyToClipboard(ReportExporter.ExportAiBriefPrompt(data)))
            {
                Notify("Could not copy AI Brief to the clipboard.", ToastSeverity.Error);
                return;
            }
            RecordExportAudit("CopyAiBrief", data.Privacy.HidesPersonalDetails ? "clipboard:anonymized" : "clipboard:secrets-redacted", emitToast: false);
            Notify(data.Privacy.HidesPersonalDetails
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
    private Task ExportAiBriefJsonAsync() => ExportAsync("ExportAiBriefJson", "ai-brief", "json", data => Encoding.UTF8.GetBytes(ReportExporter.ExportAiBriefJson(data)), AfterExport.OpenFolder);

    [RelayCommand]
    public Task ExportHtmlReportAsync() => ExportAsync("ExportHtmlReport", "report", "html", data => Encoding.UTF8.GetBytes(ReportExporter.ExportHtml(data)), AfterExport.OpenFile);

    [RelayCommand]
    private Task ExportJsonReportAsync() => ExportAsync("ExportFullReportJson", "report", "json", data => Encoding.UTF8.GetBytes(ReportExporter.ExportJson(data)), AfterExport.OpenFolder);

    [RelayCommand]
    private Task ExportCsvInventoryAsync() => ExportAsync("ExportCsvInventory", "apps", "csv", data => Encoding.UTF8.GetBytes(ReportExporter.ExportCsvInventory(data)), AfterExport.Nothing);

    [RelayCommand]
    private Task ExportMarkdownReportAsync() => ExportAsync("ExportMarkdownSummary", "short-report", "md", data => Encoding.UTF8.GetBytes(ReportExporter.ExportMarkdownSummary(data)), AfterExport.Nothing);

    [RelayCommand]
    private Task ExportPlainTextReportAsync() => ExportAsync("ExportPlainTextReport", "short-report", "txt", data => Encoding.UTF8.GetBytes(ReportExporter.ExportPlainText(data)), AfterExport.OpenFile);

    [RelayCommand]
    private Task ExportPdfReportAsync() => ExportAsync("ExportPdfReport", "short-report", "pdf", ReportExporter.ExportPdfBytes, AfterExport.OpenFile);

    [RelayCommand]
    public Task ExportManifestAsync() => ExportAsync("ExportManifest", "manifest", "json", _ => Encoding.UTF8.GetBytes(ReportExporter.ExportManifest(_snapshot!)), AfterExport.Nothing);

    [RelayCommand]
    public void ExportSupportBundle()
    {
        if (_snapshot is null) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            var path = NewReportPath("bundle", "zip");
            ReportExporter.ExportSupportBundleZip(path, CreateReportData(_snapshot), _logger.ReadRecentEntries(ReportExporter.MaxBundleLogLines), _snapshot.MachineName, _snapshot.UserName);
            RecordExportAudit("ExportSupportBundleZip", path, emitToast: true);
            OpenPath(ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", "Support bundle export failed", ex);
            Notify($"Support bundle export failed: {ex.Message}", ToastSeverity.Error);
        }
    }

    private enum AfterExport { Nothing, OpenFile, OpenFolder }

    private async Task ExportAsync(string action, string name, string extension, Func<ReportData, byte[]> render, AfterExport after)
    {
        if (_snapshot is not { } scan) { Notify("Run a scan first.", ToastSeverity.Info); return; }
        try
        {
            var path = NewReportPath(name, extension);
            await File.WriteAllBytesAsync(path, render(CreateReportData(scan)));
            RecordExportAudit(action, path, emitToast: true);
            if (after != AfterExport.Nothing) OpenPath(after == AfterExport.OpenFile ? path : ReportsDirectoryPath);
        }
        catch (Exception ex)
        {
            _logger.Error("Reports", $"{action} failed", ex);
            Notify($"The {extension.ToUpperInvariant()} file could not be saved: {ex.Message}", ToastSeverity.Error);
        }
    }

    // Reports get the whole history, not only the newest entries this page shows
    private ReportData CreateReportData(DeviceScanSnapshot scan) =>
        ReportData.Create(scan, _db.GetRecentAuditEvents(int.MaxValue), _latestDiff, _getAnonymizeAiExports(), UpdatePlanner.ForThisPc(scan, _db));

    private string NewReportPath(string name, string extension)
    {
        Directory.CreateDirectory(ReportsDirectoryPath);
        return Path.Combine(ReportsDirectoryPath, $"localguard-{name}-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.{extension}");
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
            RunContext.Log.Error("Activity", "The reports folder could not be opened", ex);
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
