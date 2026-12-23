using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>Setup lists: remember which apps a PC has, compare, and install all missing ones on a new PC.</summary>
public sealed partial class RecoveryViewModel
{
    private ManifestBaselineRecord? _comparedList;
    private Action? _stopSetup;

    [ObservableProperty] private string _driftSummaryText = "A setup list remembers which apps this PC has. Open it on a new PC to install them all at once.";
    [ObservableProperty] private bool _isInstallingSetup;
    [ObservableProperty] private bool _hasInstallableApps;

    public ObservableCollection<ManifestBaselineRecord> SavedBaselines { get; } = [];
    public ObservableCollection<SetupAppRow> MissingApps { get; } = [];
    public ObservableCollection<ManualApp> MissingManualApps { get; } = [];
    public ObservableCollection<ManifestVersionDrift> VersionDriftPackages { get; } = [];
    public ObservableCollection<ManifestPackageEntry> ExtraBaselinePackages { get; } = [];

    public void ReloadBaselines() => ViewModelHelpers.ReplaceCollection(SavedBaselines, _db.GetManifestBaselines());

    /// <summary>The list of this PC as file content, or null before the first scan.</summary>
    public string? BuildSetupList() => _snapshot is null ? null : WorkstationManifestService.SerializeManifest(WorkstationManifestService.CreateFromSnapshot(_snapshot));

    public void ReportSetupList(string message) => _setShellStatus(message);

    [RelayCommand]
    private void SaveCurrentAsBaseline()
    {
        if (_snapshot is null)
        {
            _setShellStatus("Scan this PC first, then save its list.");
            return;
        }

        var manifest = WorkstationManifestService.CreateFromSnapshot(_snapshot);
        var id = $"baseline-{DateTime.UtcNow:yyyyMMddHHmmss}";
        var name = $"{_snapshot.MachineName} ({DateTime.Now:yyyy-MM-dd HH:mm}) · {manifest.Packages.Count} apps";
        _db.SaveManifestBaseline(id, name, _snapshot.OsInfo.Platform, WorkstationManifestService.SerializeManifest(manifest));
        _db.AppendAudit(new AuditRecord
        {
            Source = "Recovery",
            Action = "SaveManifestBaseline",
            Target = id,
            Reason = "The user saved the list of apps on this PC",
            Result = $"Saved {manifest.Packages.Count} apps",
            VerificationStatus = "Verified",
            Details = name
        });

        ReloadBaselines();
        _onHistoryChanged();
        _setShellStatus($"Saved the setup list '{name}'.");
    }

    [RelayCommand]
    private void CompareAgainstLatestBaseline() => CompareBaseline(_db.GetManifestBaselines().FirstOrDefault());

    [RelayCommand]
    private void CompareBaseline(ManifestBaselineRecord? list)
    {
        if (_snapshot is null)
        {
            _setShellStatus("Scan this PC first, then compare it with a list.");
            return;
        }

        if (list is null)
        {
            _setShellStatus("There is no saved list yet.");
            return;
        }

        if (WorkstationManifestService.ParseManifestJson(list.ManifestJson) is not { } manifest)
        {
            _setShellStatus($"The list '{list.Name}' could not be read.");
            return;
        }

        _comparedList = list;
        var report = WorkstationManifestService.Compare(manifest, _snapshot.SoftwareInventory, list.Name);
        ViewModelHelpers.ReplaceCollection(MissingApps, report.MissingPackages.DistinctBy(p => (p.Source.ToUpperInvariant(), p.Id.ToUpperInvariant())).Select(p => new SetupAppRow(p)));
        ViewModelHelpers.ReplaceCollection(MissingManualApps, report.MissingManualApps);
        ViewModelHelpers.ReplaceCollection(VersionDriftPackages, report.VersionDrifts);
        ViewModelHelpers.ReplaceCollection(ExtraBaselinePackages, report.ExtraPackages);
        HasInstallableApps = MissingApps.Any(a => a.App.CanAutoInstall);
        DriftSummaryText = $"{list.Name} · {report.MatchingCount} here in the same version · {report.VersionDrifts.Count} here in another version · {MissingApps.Count} missing · {MissingManualApps.Count} to get from the maker · {ExtraBaselinePackages.Count} only here";
        _setShellStatus(DriftSummaryText);
    }

    [RelayCommand]
    private void DeleteBaseline(ManifestBaselineRecord? list)
    {
        if (list is null) return;
        _db.DeleteManifestBaseline(list.Id);
        ReloadBaselines();
        _setShellStatus($"Removed the setup list '{list.Name}'.");
    }

    public void LoadImportedManifestJson(string json, string sourceLabel)
    {
        if (_snapshot is null)
        {
            _setShellStatus("Scan this PC first, then open the list.");
            return;
        }

        if (WorkstationManifestService.ParseManifestJson(json) is not { } manifest)
        {
            _setShellStatus($"'{sourceLabel}' is not a LocalGuard setup list.");
            return;
        }

        // The file is stored the way LocalGuard understood it, so nothing else in it is kept
        var list = new ManifestBaselineRecord { Id = $"imported-{DateTime.UtcNow:yyyyMMddHHmmss}", Name = $"From {sourceLabel} · {manifest.Packages.Count} apps", Platform = manifest.Platform, ManifestJson = WorkstationManifestService.SerializeManifest(manifest) };
        _db.SaveManifestBaseline(list.Id, list.Name, list.Platform, list.ManifestJson);
        ReloadBaselines();
        CompareBaseline(list);
        _db.AppendAudit(new AuditRecord
        {
            Source = "Recovery",
            Action = "ImportManifestJson",
            Target = sourceLabel,
            Reason = "The user opened a setup list",
            Result = $"{MissingApps.Count} missing, {VersionDriftPackages.Count} in another version",
            VerificationStatus = "Verified"
        });
        _onHistoryChanged();
    }

    [RelayCommand]
    private Task InstallTickedAppsAsync() => InstallAsync([.. MissingApps.Where(a => a is { IsTicked: true, App.CanAutoInstall: true }).Select(a => a.App)]);

    [RelayCommand]
    private Task InstallMissingPackageAsync(ManifestPackageEntry? app) => app is null ? Task.CompletedTask : InstallAsync([app]);

    [RelayCommand]
    private void StopSetup() => _stopSetup?.Invoke();

    private async Task InstallAsync(IReadOnlyList<ManifestPackageEntry> apps)
    {
        if (apps.FirstOrDefault(a => !WorkstationManifestService.CanInstall(a.Source, a.Id)) is { } refused)
        {
            _setShellStatus($"'{refused.Id}' is not a valid name for {refused.Source}, so it is not installed.");
            return;
        }

        if (apps.Count == 0)
        {
            _setShellStatus("Tick at least one app first.");
            return;
        }

        if (IsInstallingSetup || !await _confirmSpec(DescribeSetup(apps))) return;
        IsInstallingSetup = true;
        using var cts = new CancellationTokenSource();
        _stopSetup = cts.Cancel;
        IProgress<string> progress = new Progress<string>(text => { if (IsInstallingSetup) _setShellStatus($"{text}…"); });
        try
        {
            var results = await _setup.InstallAsync(apps, progress.Report, cts.Token);
            await _refreshScan();
            if (_comparedList is not null) CompareBaseline(_comparedList);
            ShowSetupResults(results);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "Installing from a setup list failed", ex);
            _setShellStatus($"The installation stopped: {ex.Message}");
        }
        finally
        {
            _stopSetup = null;
            IsInstallingSetup = false;
        }
    }

    private static ActionConfirmationSpec DescribeSetup(IReadOnlyList<ManifestPackageEntry> apps)
    {
        var asAdministrator = apps.Count(SetupInstaller.NeedsAdministrator);
        return new ActionConfirmationSpec
        {
            Title = apps.Count == 1 ? $"Install {apps[0].Id}" : $"Install {apps.Count} Apps",
            Target = string.Join(", ", apps.Select(a => a.Id)),
            Safety = SafetyClassification.PotentiallyDisruptive,
            WhatChanges = "Installs the newest version of each app from the source named in the list. Only go on if you know these names. By continuing you accept the license terms of their makers.",
            WhatStaysUntouched = "Apps you already have, your files and your settings.",
            ElevationNote = asAdministrator == 0 ? "No administrator permission is needed." : $"Windows asks for permission once, for {asAdministrator} of them.",
            UndoNote = "You can uninstall each app on the Applications page.",
            ConfirmVerb = "Install"
        };
    }

    /// <summary>What an installer says and what a new scan finds are two things, so both are shown.</summary>
    private void ShowSetupResults(List<SetupResult> results)
    {
        var confirmed = 0;
        foreach (var result in results)
        {
            var isThere = _snapshot?.SoftwareInventory.Applications.Exists(a => a.Source.Equals(result.App.Source, StringComparison.OrdinalIgnoreCase) && (a.PackageId ?? a.Name).Equals(result.App.Id, StringComparison.OrdinalIgnoreCase)) == true;
            if (isThere) confirmed++;
            var details = result.Succeeded && !isThere ? "The installer reported success, but the app was not found afterwards. It may need a restart." : result.Details;
            if (!isThere && MissingApps.FirstOrDefault(a => a.App.Id == result.App.Id && a.App.Source == result.App.Source) is { } row) (row.Note, row.IsTicked) = (details, false);
            _db.AppendAudit(new AuditRecord
            {
                Source = "SetupList",
                Action = "InstallFromSetupList",
                Target = $"{result.App.Source} {result.App.Id}",
                Reason = "Chosen from a setup list",
                PrivilegeLevel = SetupInstaller.NeedsAdministrator(result.App) ? "ElevatedSingleSession" : "StandardUser",
                Result = result.Succeeded ? "Succeeded" : "Failed",
                VerificationStatus = isThere ? "Verified" : result.Succeeded ? "PendingVerification" : "Failed",
                Details = details
            });
        }

        _onHistoryChanged();
        _setShellStatus(confirmed == results.Count ? $"All {confirmed} apps are installed." : $"{confirmed} of {results.Count} apps are installed. The others are marked with the reason.");
    }
}
