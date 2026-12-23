using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

public sealed partial class RecoveryViewModel : ObservableObject
{
    private readonly LocalGuardDb _db;
    private readonly ChronologicalPipelineEngine _pipeline;
    private readonly LocalNotificationService _notifications;
    private readonly Func<BrokerActionId, string?, string, Task> _runBroker;
    private readonly Func<BrokerActionId, string?, string?, string, Task> _runBrokerVersioned;
    private readonly Func<string, string, SafetyClassification, string, Task<bool>> _confirmAction;
    private readonly Func<Task> _exportManifest;
    private readonly Action _exportBundle;
    private readonly Func<bool> _tryAcquireBusy;
    private readonly Action _releaseBusy;
    private readonly Func<Task> _refreshScan;
    private readonly Action<string> _setShellStatus;
    private readonly Action _onHistoryChanged;

    private DeviceScanSnapshot? _snapshot;

    [ObservableProperty] private string _systemRestoreSummaryText = "Unknown";
    [ObservableProperty] private string _scheduledScanSummaryText = "Not configured";
    [ObservableProperty] private string _driftSummaryText = "Save a Known-Good Baseline to detect drift or restore missing packages.";
    [ObservableProperty] private string _selectedScheduleFrequency = "WEEKLY";
    [ObservableProperty] private string _selectedScheduleDay = "SUN";
    [ObservableProperty] private string _scheduleTimeText = "10:00";
    [ObservableProperty] private bool _scheduleScanOnline = true;
    [ObservableProperty] private bool _scheduleNotifyOnFindings = true;
    [ObservableProperty] private bool _scheduleAutoUpdateCleanup;
    [ObservableProperty] private string _scheduleOnlySummaryText = "All supported managers";
    [ObservableProperty] private string _activeSubView = "Restore";

    public ObservableCollection<SelectableEcosystemItem> ScheduleEcosystemFilters { get; } = [];

    [RelayCommand]
    private void SelectSubView(string view) => ActiveSubView = view;

    public string[] ScheduleFrequencyOptions { get; } = ["DAILY", "WEEKLY"];
    public string[] ScheduleDayOptions { get; } = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

    public ObservableCollection<RestorePointInfo> RestorePoints { get; } = [];
    public ObservableCollection<PackageRollbackRecord> RollbackHistory { get; } = [];
    public ObservableCollection<ManifestBaselineRecord> SavedBaselines { get; } = [];
    public ObservableCollection<ManifestPackageEntry> MissingBaselinePackages { get; } = [];
    public ObservableCollection<ManifestVersionDrift> VersionDriftPackages { get; } = [];
    public ObservableCollection<ManifestPackageEntry> ExtraBaselinePackages { get; } = [];

    [GeneratedRegex(@"^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NpmPackageIdRegex();

    [GeneratedRegex(@"^([a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ScoopPackageIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NativePackageIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex PyPiOrCrateIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9][A-Za-z0-9._+-]*){0,2}$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex HomebrewFormulaRegex();

    [GeneratedRegex(@"^([01]\d|2[0-3]):[0-5]\d$", RegexOptions.None, matchTimeoutMilliseconds: 1000)]
    private static partial Regex ScheduleTimeRegex();

    internal static bool IsSafeManifestPackageId(string? source, string? packageId)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(packageId)) return false;
        var id = packageId.Trim();
        if (id.Length > 128 || id.StartsWith('-') || id.Contains("..", StringComparison.Ordinal) || id.Contains('\\') || id.Contains(':'))
        {
            return false;
        }
        foreach (var ch in id)
        {
            if (ch < 0x20 || ch == 0x7f || char.IsWhiteSpace(ch)) return false;
        }

        if (source.Equals("npm", StringComparison.OrdinalIgnoreCase) || source.Equals("pnpm", StringComparison.OrdinalIgnoreCase))
        {
            return NpmPackageIdRegex().IsMatch(id);
        }
        if (source.Equals("Scoop", StringComparison.OrdinalIgnoreCase))
        {
            return ScoopPackageIdRegex().IsMatch(id);
        }
        if (source.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase) || source.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase))
        {
            return NativePackageIdRegex().IsMatch(id);
        }
        if (source.Equals("pip", StringComparison.OrdinalIgnoreCase) ||
            source.Equals("pipx", StringComparison.OrdinalIgnoreCase) ||
            source.Equals("uv", StringComparison.OrdinalIgnoreCase) ||
            source.Equals("dotnet-tool", StringComparison.OrdinalIgnoreCase) ||
            source.Equals("cargo", StringComparison.OrdinalIgnoreCase))
        {
            return PyPiOrCrateIdRegex().IsMatch(id);
        }
        if (source.Equals("Homebrew", StringComparison.OrdinalIgnoreCase))
        {
            return !id.EndsWith(".rb", StringComparison.OrdinalIgnoreCase) && HomebrewFormulaRegex().IsMatch(id);
        }
        return false;
    }

    public RecoveryViewModel(
        LocalGuardDb db,
        ChronologicalPipelineEngine pipeline,
        LocalNotificationService notifications,
        Func<BrokerActionId, string?, string, Task> runBroker,
        Func<BrokerActionId, string?, string?, string, Task> runBrokerVersioned,
        Func<string, string, SafetyClassification, string, Task<bool>> confirmAction,
        Func<Task> exportManifest,
        Action exportBundle,
        Func<bool> tryAcquireBusy,
        Action releaseBusy,
        Func<Task> refreshScan,
        Action<string> setShellStatus,
        Action onHistoryChanged,
        PackageAdapterRegistry? registry = null)
    {
        _db = db;
        _pipeline = pipeline;
        _notifications = notifications;
        _runBroker = runBroker;
        _runBrokerVersioned = runBrokerVersioned;
        _confirmAction = confirmAction;
        _exportManifest = exportManifest;
        _exportBundle = exportBundle;
        _tryAcquireBusy = tryAcquireBusy;
        _releaseBusy = releaseBusy;
        _refreshScan = refreshScan;
        _setShellStatus = setShellStatus;
        _onHistoryChanged = onHistoryChanged;

        if (registry is not null)
        {
            foreach (var adapter in registry.GetSupportedAdapters().OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase))
            {
                ScheduleEcosystemFilters.Add(new SelectableEcosystemItem(adapter.Id, adapter.DisplayName, UpdateScheduleOnlySummary));
            }
        }
        UpdateScheduleOnlySummary();

        ReloadBaselines();
        ReloadRollbackHistory();
    }

    private void UpdateScheduleOnlySummary()
    {
        var count = ScheduleEcosystemFilters.Count(e => e.IsSelected);
        ScheduleOnlySummaryText = count == 0
            ? "All supported managers"
            : $"{count} manager(s) selected for auto-update";
    }

    [RelayCommand]
    private void ClearScheduleEcosystemFilter()
    {
        foreach (var item in ScheduleEcosystemFilters) item.IsSelected = false;
        UpdateScheduleOnlySummary();
    }

    public void UpdateFromSnapshot(DeviceScanSnapshot snapshot)
    {
        _snapshot = snapshot;
        SystemRestoreSummaryText = snapshot.RecoveryInfo.SystemRestoreSummary;
        ScheduledScanSummaryText = snapshot.RecoveryInfo.ScheduledScanSummary;
        ViewModelHelpers.ReplaceCollection(RestorePoints, snapshot.RecoveryInfo.RestorePoints ?? []);
        ReloadBaselines();
        ReloadRollbackHistory();
    }

    public void ReloadBaselines() =>
        ViewModelHelpers.ReplaceCollection(SavedBaselines, _db.GetManifestBaselines());

    public void ReloadRollbackHistory() =>
        ViewModelHelpers.ReplaceCollection(RollbackHistory, _db.GetRecentRollbackRecords(30));

    [RelayCommand]
    private void SaveCurrentAsBaseline()
    {
        if (_snapshot is null)
        {
            _setShellStatus("Run a device scan before saving a Known-Good Baseline.");
            return;
        }

        var manifest = WorkstationManifestService.CreateFromSnapshot(_snapshot);
        var json = WorkstationManifestService.SerializeManifest(manifest);
        var id = $"baseline-{DateTime.UtcNow:yyyyMMddHHmmss}";
        var name = $"{_snapshot.MachineName} ({DateTime.Now:yyyy-MM-dd HH:mm}) · {manifest.Packages.Count} pkgs";

        _db.SaveManifestBaseline(id, name, _snapshot.OsInfo.Platform, json);
        _db.AppendAudit(new AuditRecord
        {
            Source = "Recovery",
            Action = "SaveManifestBaseline",
            Target = id,
            Reason = "User captured Known-Good Workstation Baseline",
            Result = $"Saved {manifest.Packages.Count} packages",
            VerificationStatus = "Verified",
            Details = name
        });

        ReloadBaselines();
        _onHistoryChanged();
        _setShellStatus($"Saved Known-Good Baseline '{name}'.");
    }

    [RelayCommand]
    private void CompareAgainstLatestBaseline()
    {
        var latest = SavedBaselines.FirstOrDefault() ?? _db.GetManifestBaselines().FirstOrDefault();
        CompareBaseline(latest);
    }

    [RelayCommand]
    private void CompareBaseline(ManifestBaselineRecord? baseline)
    {
        if (_snapshot is null)
        {
            _setShellStatus("Run a device scan first to compare against a baseline.");
            return;
        }

        if (baseline is null)
        {
            _setShellStatus("No saved baseline found. Click 'Save Current PC as Baseline' first.");
            return;
        }

        var manifest = WorkstationManifestService.ParseManifestJson(baseline.ManifestJson);
        if (manifest is null)
        {
            _setShellStatus($"Saved baseline '{baseline.Name}' could not be parsed.");
            return;
        }

        var report = WorkstationManifestService.Compare(manifest, _snapshot.SoftwareInventory, baseline.Name);
        DriftSummaryText = $"Compared vs '{report.BaselineName}': {report.MatchingCount} matching · {report.MissingPackages.Count} missing · {report.VersionDrifts.Count} version drift(s) · {report.ExtraPackages.Count} extra";
        ViewModelHelpers.ReplaceCollection(MissingBaselinePackages, report.MissingPackages);
        ViewModelHelpers.ReplaceCollection(VersionDriftPackages, report.VersionDrifts);
        ViewModelHelpers.ReplaceCollection(ExtraBaselinePackages, report.ExtraPackages);
        _setShellStatus(DriftSummaryText);
    }

    [RelayCommand]
    private void DeleteBaseline(ManifestBaselineRecord? baseline)
    {
        if (baseline is null) return;
        _db.DeleteManifestBaseline(baseline.Id);
        ReloadBaselines();
        _setShellStatus($"Removed saved baseline '{baseline.Name}'.");
    }

    [RelayCommand]
    private async Task InstallMissingPackageAsync(ManifestPackageEntry? pkg)
    {
        if (pkg is null) return;
        if (!IsSafeManifestPackageId(pkg.Source, pkg.Id))
        {
            _setShellStatus($"Package ID '{pkg.Id}' failed strict validation for '{pkg.Source}' and cannot be auto-installed.");
            return;
        }

        var id = pkg.Id.Trim();
        if (pkg.Source.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                await _runBrokerVersioned(BrokerActionId.WingetInstallPackage, id, null, $"Restore missing WinGet baseline package '{id}'");
                CompareAgainstLatestBaseline();
            }
            catch (Exception ex)
            {
                RunContext.Log.Error("Recovery", "A restore failed", ex);
                _setShellStatus($"Restore failed for '{id}': {ex.Message}");
            }
            return;
        }

        if (pkg.Source.Equals("Chocolatey", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                await _runBrokerVersioned(BrokerActionId.ChocoInstallPackage, id, null, $"Restore missing Chocolatey baseline package '{id}'");
                CompareAgainstLatestBaseline();
            }
            catch (Exception ex)
            {
                RunContext.Log.Error("Recovery", "A restore failed", ex);
                _setShellStatus($"Restore failed for '{id}': {ex.Message}");
            }
            return;
        }

        string? file = null;
        string[] args = [];
        if (pkg.Source.Equals("npm", StringComparison.OrdinalIgnoreCase))
        {
            file = OperatingSystem.IsWindows() ? "npm.cmd" : "npm";
            args = ["install", "-g", "--", id];
        }
        else if (pkg.Source.Equals("pnpm", StringComparison.OrdinalIgnoreCase))
        {
            file = OperatingSystem.IsWindows() ? "pnpm.cmd" : "pnpm";
            args = ["add", "-g", "--", id];
        }
        else if (pkg.Source.Equals("Scoop", StringComparison.OrdinalIgnoreCase))
        {
            file = OperatingSystem.IsWindows() ? "scoop.cmd" : "scoop";
            args = ["install", id];
        }
        else if (pkg.Source.Equals("pip", StringComparison.OrdinalIgnoreCase))
        {
            file = OperatingSystem.IsWindows() ? "python" : "python3";
            args = ["-m", "pip", "install", "--", id];
        }
        else if (pkg.Source.Equals("pipx", StringComparison.OrdinalIgnoreCase))
        {
            file = "pipx";
            args = ["install", id];
        }
        else if (pkg.Source.Equals("uv", StringComparison.OrdinalIgnoreCase))
        {
            file = "uv";
            args = ["tool", "install", "--", id];
        }
        else if (pkg.Source.Equals("dotnet-tool", StringComparison.OrdinalIgnoreCase))
        {
            file = "dotnet";
            args = ["tool", "install", "-g", id];
        }
        else if (pkg.Source.Equals("cargo", StringComparison.OrdinalIgnoreCase))
        {
            file = "cargo";
            args = ["install", "--", id];
        }
        else if (pkg.Source.Equals("Homebrew", StringComparison.OrdinalIgnoreCase))
        {
            file = "brew";
            args = ["install", "--", id];
        }

        if (file is null)
        {
            _setShellStatus($"Automatic restore is not enabled for ecosystem '{pkg.Source}'.");
            return;
        }

        var confirmed = await _confirmAction(
            "Restore Missing Package",
            $"[{pkg.Source}] {id}",
            SafetyClassification.PotentiallyDisruptive,
            $"Installs missing baseline package '{id}' using {pkg.Source}.");
        if (!confirmed)
        {
            _setShellStatus($"Cancelled restoring '{id}'.");
            return;
        }

        if (!_tryAcquireBusy()) return;
        _setShellStatus($"Installing missing {pkg.Source} package '{id}'...");
        try
        {
            var res = await ProcessRunner.RunAsync(file, args, 120_000, CancellationToken.None);
            _db.AppendAudit(new AuditRecord
            {
                Source = "RecoveryRestore",
                Action = $"InstallMissing_{pkg.Source}",
                Target = id,
                Reason = "User restored missing package from baseline manifest",
                PrivilegeLevel = "StandardUser",
                Result = res.ExitCode == 0 ? "Succeeded" : $"ExitCode={res.ExitCode}",
                VerificationStatus = res.ExitCode == 0 ? "Verified" : "Failed",
                Details = res.StdOut
            });

            if (res.ExitCode == 0)
            {
                await _refreshScan();
                CompareAgainstLatestBaseline();
                _setShellStatus($"Restored '{id}' via {pkg.Source}.");
            }
            else
            {
                _setShellStatus($"Could not restore '{id}': exit code {res.ExitCode}.");
            }
            _onHistoryChanged();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "A restore failed", ex);
            _setShellStatus($"Could not restore '{id}': {ex.Message}");
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task RollbackHistoryItemAsync(PackageRollbackRecord? record)
    {
        if (record is null) return;
        var confirmed = await _confirmAction(
            "Rollback Package Version",
            $"[{record.Source}] {record.PackageName} ({record.NewVersion} -> {record.PreviousVersion})",
            SafetyClassification.PotentiallyDisruptive,
            "Downgrades this package back to the previously recorded version.");
        if (!confirmed)
        {
            _setShellStatus($"Rollback cancelled for {record.PackageName}.");
            return;
        }

        if (!_tryAcquireBusy()) return;
        _setShellStatus($"Rolling back {record.PackageName} from {record.NewVersion} to {record.PreviousVersion}...");
        try
        {
            var (ok, summary) = await _pipeline.RollbackRecordAsync(record);
            ReloadRollbackHistory();
            _onHistoryChanged();
            if (ok)
            {
                await _refreshScan();
            }
            _setShellStatus(summary);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "A rollback failed", ex);
            _setShellStatus($"Rollback error for {record.PackageName}: {ex.Message}");
        }
        finally
        {
            _releaseBusy();
        }
    }

    [RelayCommand]
    private async Task SendTestNotificationAsync()
    {
        try
        {
            var (_, summary) = await _notifications.SendNotificationAsync(
                "LocalGuard Local Alert Test",
                "Update and security alerts are ready. They are made on this PC.");
            _setShellStatus(summary);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "The test notification failed", ex);
            _setShellStatus($"Notification test failed: {ex.Message}");
        }
    }

    public void ReportImportError(string message) =>
        _setShellStatus($"Manifest import failed: {message}");

    public void LoadImportedManifestJson(string json, string sourceLabel)
    {
        if (_snapshot is null)
        {
            _setShellStatus("Run a device scan on this PC first before comparing an imported manifest.");
            return;
        }

        var manifest = WorkstationManifestService.ParseManifestJson(json);
        if (manifest is null)
        {
            _setShellStatus($"File '{sourceLabel}' is not a valid LocalGuard manifest JSON.");
            return;
        }

        var importedId = $"imported-{DateTime.UtcNow:yyyyMMddHHmmss}";
        var importedName = $"Imported: {sourceLabel} ({manifest.Packages.Count} pkgs)";
        _db.SaveManifestBaseline(importedId, importedName, manifest.Platform, json);
        ReloadBaselines();

        var report = WorkstationManifestService.Compare(manifest, _snapshot.SoftwareInventory, importedName);
        DriftSummaryText = $"Imported '{sourceLabel}': {report.MatchingCount} matching · {report.MissingPackages.Count} missing · {report.VersionDrifts.Count} version drift(s) · {report.ExtraPackages.Count} extra";
        ViewModelHelpers.ReplaceCollection(MissingBaselinePackages, report.MissingPackages);
        ViewModelHelpers.ReplaceCollection(VersionDriftPackages, report.VersionDrifts);
        ViewModelHelpers.ReplaceCollection(ExtraBaselinePackages, report.ExtraPackages);
        _db.AppendAudit(new AuditRecord
        {
            Source = "Recovery",
            Action = "ImportManifestJson",
            Target = sourceLabel,
            Reason = "User imported portable workstation manifest for cross-PC migration check",
            Result = $"{report.MissingPackages.Count} missing, {report.VersionDrifts.Count} drifted",
            VerificationStatus = "Verified"
        });
        _onHistoryChanged();
        _setShellStatus(DriftSummaryText);
    }

    [RelayCommand] private Task RunCreateRestorePointAsync() => _runBroker(BrokerActionId.CreateRestorePoint, null, "Create System Restore point");

    [RelayCommand]
    private Task EnableScheduledScanAsync()
    {
        var spec = BuildScheduleSpec(unattendedUpdate: false);
        if (spec is null)
        {
            _setShellStatus("Enter a valid 24-hour schedule time (HH:mm) and valid day before scheduling.");
            return Task.CompletedTask;
        }
        return _runBroker(BrokerActionId.ScheduleScanTask, spec, $"Enable LocalGuard scheduled scan ({spec})");
    }

    [RelayCommand]
    private Task ScheduleAutoUpdateAsync()
    {
        var spec = BuildScheduleSpec(unattendedUpdate: true);
        if (spec is null)
        {
            _setShellStatus("Enter a valid 24-hour schedule time (HH:mm) and valid day before scheduling.");
            return Task.CompletedTask;
        }
        return _runBroker(BrokerActionId.ScheduleUnattendedUpdateTask, spec, $"Schedule unattended safe conservative auto-updates ({spec})");
    }

    internal string? BuildScheduleSpec()
    {
        var rawTime = (ScheduleTimeText ?? string.Empty).Trim();
        if (!ScheduleTimeRegex().IsMatch(rawTime)) return null;

        var freq = (SelectedScheduleFrequency ?? string.Empty).Trim();
        if (freq.Equals("DAILY", StringComparison.OrdinalIgnoreCase))
        {
            return $"DAILY@{rawTime}";
        }

        var day = (SelectedScheduleDay ?? string.Empty).Trim().ToUpperInvariant();
        if (!ScheduleDayOptions.Contains(day, StringComparer.Ordinal)) return null;
        return $"WEEKLY:{day}@{rawTime}";
    }

    internal string? BuildScheduleSpec(bool unattendedUpdate)
    {
        var baseSpec = BuildScheduleSpec();
        if (baseSpec is null) return null;

        var options = new List<string>();
        if (unattendedUpdate)
        {
            options.Add(ScheduleNotifyOnFindings ? "NOTIFY" : "SILENT");
            options.Add(ScheduleAutoUpdateCleanup ? "CLEANUP" : "NOCLEANUP");
            var selectedSources = ScheduleEcosystemFilters
                .Where(e => e.IsSelected)
                .Select(e => e.Id)
                .Take(12)
                .ToList();
            if (selectedSources.Count > 0)
            {
                options.Add($"ONLY:{string.Join("+", selectedSources)}");
            }
        }
        else
        {
            options.Add(ScheduleScanOnline ? "ONLINE" : "OFFLINE");
            options.Add(ScheduleNotifyOnFindings ? "NOTIFY" : "SILENT");
        }

        return $"{baseSpec}|{string.Join(",", options)}";
    }

    [RelayCommand] private Task DisableScheduledScanAsync() => _runBroker(BrokerActionId.RemoveScheduledScanTask, null, "Remove LocalGuard scheduled scan");
    [RelayCommand] private Task DisableAutoUpdateTaskAsync() => _runBroker(BrokerActionId.RemoveAutoUpdateTask, null, "Remove LocalGuard unattended auto-update task");
    [RelayCommand]
    private async Task ExportManifestAsync()
    {
        try
        {
            await _exportManifest();
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "The manifest could not be exported", ex);
            _setShellStatus($"Manifest export failed: {ex.Message}");
        }
    }
    [RelayCommand] private void ExportSupportBundle() => _exportBundle();
}
