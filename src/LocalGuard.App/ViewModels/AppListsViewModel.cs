using System.Text;
using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>Lists of apps: remember what a PC has, and install what is missing on a new one.</summary>
public sealed class AppListsViewModel(LocalGuardDb db, SetupInstaller installer, Shell shell)
{
    private static readonly FileChoice File = new("List of apps", "my-apps", "json", "Lists of apps");
    private readonly Dictionary<string, ManifestDriftReport?> _reports = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _notes = new(StringComparer.OrdinalIgnoreCase);
    private Action? _stop;

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public IReadOnlyList<ManifestBaselineRecord> Lists { get; private set; } = db.GetManifestBaselines();
    public bool IsInstalling { get; private set; }

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        Reload();
    }

    /// <summary>Why this app was not installed, or null.</summary>
    public string? NoteOf(ManifestPackageEntry app) => _notes.GetValueOrDefault(KeyOf(app));

    /// <summary>What differs between a list and this PC. Null when the list cannot be read or nothing was scanned yet.</summary>
    public ManifestDriftReport? Compare(ManifestBaselineRecord list)
    {
        if (Scan is null) return null;
        if (_reports.TryGetValue(list.Id, out var known)) return known;
        var report = WorkstationManifestService.ParseManifestJson(list.ManifestJson) is { } manifest ? WorkstationManifestService.Compare(manifest, Scan.SoftwareInventory, list.Name) : null;
        if (report is not null) report.MissingPackages = [.. report.MissingPackages.DistinctBy(KeyOf, StringComparer.OrdinalIgnoreCase)];
        return _reports[list.Id] = report;
    }

    public void Save()
    {
        if (Scan is null) return;
        var list = WorkstationManifestService.CreateFromSnapshot(Scan);
        var id = $"baseline-{DateTime.UtcNow:yyyyMMddHHmmss}";
        db.SaveManifestBaseline(id, "This PC", Scan.OsInfo.Platform, WorkstationManifestService.SerializeManifest(list));
        Record("SaveManifestBaseline", id, "The person saved the list of apps on this PC", $"Saved {list.Packages.Count} apps");
        Reload();
        shell.Notify($"Saved a list of {PageParts.Count(list.Packages.Count, "app")}.", ToastSeverity.Success);
    }

    public async Task SaveAsFileAsync()
    {
        if (Scan is null) return;
        var list = WorkstationManifestService.SerializeManifest(WorkstationManifestService.CreateFromSnapshot(Scan));
        if (await shell.SaveFile(File, Encoding.UTF8.GetBytes(list)) is { } name) shell.Notify($"Saved as {name}. Open it in LocalGuard on the new PC.", ToastSeverity.Success);
    }

    public async Task OpenFileAsync()
    {
        if (await shell.OpenFile(File) is { } file) Import(file.Text, file.Name);
    }

    internal void Import(string text, string name)
    {
        if (WorkstationManifestService.ParseManifestJson(text) is not { } list)
        {
            shell.Notify($"{name} is not a list of apps from LocalGuard.", ToastSeverity.Error);
            return;
        }

        // Stored the way LocalGuard understood it, so nothing else in the file is kept
        var id = $"imported-{DateTime.UtcNow:yyyyMMddHHmmss}";
        db.SaveManifestBaseline(id, name, list.Platform, WorkstationManifestService.SerializeManifest(list));
        Record("ImportManifestJson", name, "The person opened a list of apps", $"{list.Packages.Count} apps in the list");
        Reload();
        shell.OpenPage(PcPages.ListPath + id);
    }

    public async Task DeleteAsync(string id)
    {
        if (Lists.FirstOrDefault(l => l.Id == id) is not { } list) return;
        var isYes = await shell.Confirm(new ActionConfirmationSpec
        {
            Title = "Delete this list?", Target = list.Name, Safety = SafetyClassification.Destructive, IsDestructive = true, WhatChanges = "LocalGuard forgets this list.",
            WhatStaysUntouched = "All apps, and lists that you saved as a file.", ElevationNote = "No permission needed. Takes a second.", UndoNote = "Cannot be undone.", ConfirmVerb = ButtonNames.DeleteList
        });
        if (!isYes) return;
        db.DeleteManifestBaseline(id);
        Record("DeleteManifestBaseline", id, "The person deleted a list of apps", "Deleted");
        Reload();
        shell.Notify($"The list \"{list.Name}\" was deleted.", ToastSeverity.Success);
    }

    public void Stop() => _stop?.Invoke();

    public async Task InstallAsync(IReadOnlyList<ManifestPackageEntry> apps)
    {
        if (apps.Count == 0 || IsInstalling) return;
        if (apps.FirstOrDefault(a => !WorkstationManifestService.CanInstall(a.Source, a.Id)) is { } refused)
        {
            shell.Notify($"'{refused.Id}' is not a valid name for {refused.Source}, so it is not installed.", ToastSeverity.Error);
            return;
        }

        if (!await shell.Confirm(Question(apps))) return;
        IsInstalling = true;
        using var cts = new CancellationTokenSource();
        _stop = cts.Cancel;
        IProgress<string> progress = new Progress<string>(text => { if (IsInstalling) shell.Say($"{text}…"); });
        try
        {
            Tell();
            var results = await installer.InstallAsync(apps, progress.Report, cts.Token);
            await shell.Rescan();
            Finish(results);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("AppLists", "Installing from a list failed", ex);
            shell.Notify($"The installation stopped: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            _stop = null;
            IsInstalling = false;
            Tell();
        }
    }

    private static ActionConfirmationSpec Question(IReadOnlyList<ManifestPackageEntry> apps)
    {
        var asAdministrator = apps.Count(SetupInstaller.NeedsAdministrator);
        return new ActionConfirmationSpec
        {
            Title = apps.Count == 1 ? $"Install {apps[0].Name}?" : $"Install {apps.Count} apps?", Target = string.Join(", ", apps.Select(a => a.Id)), Safety = SafetyClassification.PotentiallyDisruptive,
            WhatChanges = "Installs the newest version of each. Only go on if you know these names. You accept the terms of their makers.", WhatStaysUntouched = "Apps you already have, your files and your settings.",
            ElevationNote = asAdministrator == 0 ? "No permission needed." : $"Windows asks for permission once, for {asAdministrator} of them.",
            AdminPromptNote = asAdministrator == 0 ? null : AdminPrompt.ForHelper(), UndoNote = $"Each app can be uninstalled under {ScreenNames.Apps}.", ConfirmVerb = ButtonNames.InstallOne
        };
    }

    /// <summary>What an installer says and what a new scan finds are two things, so both are kept.</summary>
    private void Finish(List<SetupResult> results)
    {
        var done = 0;
        foreach (var result in results)
        {
            var isThere = Scan!.SoftwareInventory.Applications.Exists(a => KeyOf(a.Source, a.PackageId ?? a.Name).Equals(KeyOf(result.App), StringComparison.OrdinalIgnoreCase));
            var details = result.Succeeded && !isThere ? "The installer reported success, but the app was not found afterwards. It may need a restart." : result.Details;
            if (isThere) done++;
            else _notes[KeyOf(result.App)] = details;
            db.AppendAudit(new AuditRecord
            {
                Source = "SetupList", Action = "InstallFromSetupList", Target = $"{result.App.Source} {result.App.Id}", Reason = "Chosen from a list of apps",
                PrivilegeLevel = SetupInstaller.NeedsAdministrator(result.App) ? "ElevatedSingleSession" : "StandardUser", Result = result.Succeeded ? "Succeeded" : "Failed",
                VerificationStatus = isThere ? "Verified" : result.Succeeded ? "PendingVerification" : "Failed", Details = details
            });
        }

        shell.HistoryChanged();
        shell.Notify(done == results.Count ? $"{PageParts.Count(done, "app")} installed." : $"{done} of {results.Count} apps are installed. The page of the list says why the others are not.", done == results.Count ? ToastSeverity.Success : ToastSeverity.Warning);
    }

    private void Record(string action, string target, string reason, string result)
    {
        db.AppendAudit(new AuditRecord { Source = "AppLists", Action = action, Target = target, Reason = reason, Result = result, VerificationStatus = "Verified" });
        shell.HistoryChanged();
    }

    private void Reload()
    {
        Lists = db.GetManifestBaselines();
        _reports.Clear();
        Tell();
    }

    private static string KeyOf(ManifestPackageEntry app) => KeyOf(app.Source, app.Id);

    private static string KeyOf(string source, string id) => $"{source}:{id}";

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
