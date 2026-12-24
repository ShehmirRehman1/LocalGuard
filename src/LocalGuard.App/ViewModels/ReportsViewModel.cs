using System.Text;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

public enum ReportKind
{
    WebPage,
    Pdf,
    Text,
    Markdown,
    AppsTable,
    ShortForAi,
    EverythingForAi,
    ForSupport
}

/// <summary>Copies and saves reports. They stay on this PC until the person sends them somewhere.</summary>
/// <param name="copy">Puts a text on the clipboard. False when that did not work.</param>
public sealed class ReportsViewModel(LocalGuardDb db, ILocalGuardLogger logger, Shell shell, Func<bool> hidesPersonalDetails, Func<string, Task<bool>> copy, string? folder = null)
{
    private readonly HashSet<ReportKind> _saved = [];
    private DeviceScanSnapshot? _scan;
    private SnapshotDiff? _changes;

    public event EventHandler? Changed;

    public string Folder { get; } = folder ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "reports");
    public bool CanSave => _scan is not null;
    public bool HidesPersonalDetails => hidesPersonalDetails();

    /// <summary>The one that is being written right now.</summary>
    public ReportKind? Saving { get; private set; }

    /// <summary>Opens a saved file, or the folder. Says so when that is not possible.</summary>
    internal Action<string, string, Action<string>> OpenPath { get; init; } = (path, root, problem) =>
    {
        if (!ShellLauncher.OpenLocalPath(path, root, Directory.Exists(path), out var error)) problem($"It is saved, but could not be opened. {error}");
    };

    /// <summary>True when this kind was saved since the last scan.</summary>
    public bool IsSaved(ReportKind kind) => _saved.Contains(kind);

    public void Show(DeviceScanSnapshot scan, SnapshotDiff? changes)
    {
        (_scan, _changes) = (scan, changes);
        _saved.Clear();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public async Task CopyAsync()
    {
        if (_scan is not { } scan) return;
        try
        {
            var (text, isHidden) = await Task.Run(() => DataOf(scan) is var data ? (ReportExporter.ExportAiBriefPrompt(data), data.Privacy.HidesPersonalDetails) : default);
            if (!await copy(text))
            {
                shell.Notify("Windows did not let LocalGuard copy the report. Try it again.", ToastSeverity.Error);
                return;
            }

            Remember("CopyAiBrief", "The clipboard");
            shell.Notify(isHidden ? "Copied. Your name and this PC's name are hidden." : "Copied. It contains your name and this PC's name.", ToastSeverity.Success);
        }
        catch (Exception ex)
        {
            logger.Error("Reports", "The report could not be copied", ex);
            shell.Notify($"The report could not be copied: {ex.Message}", ToastSeverity.Error);
        }
    }

    public async Task SaveAsync(ReportKind kind)
    {
        if (_scan is not { } scan || Saving is not null) return;
        Saving = kind;
        Changed?.Invoke(this, EventArgs.Empty);
        try
        {
            var (action, name, ending) = FileOf(kind);
            Directory.CreateDirectory(Folder);
            var path = Path.Combine(Folder, $"localguard-{name}-{DateTime.Now:yyyy-MM-dd_HH-mm-ss}.{ending}");
            await Task.Run(() => Write(kind, path, scan));
            _saved.Add(kind);
            Remember(action, path);
            shell.Notify($"Saved {Path.GetFileName(path)}", ToastSeverity.Success);
            // What Windows can show opens at once. The others are for sending, so their folder opens
            OpenPath(kind is ReportKind.WebPage or ReportKind.Pdf or ReportKind.Text ? path : Folder, Folder, problem => shell.Notify(problem, ToastSeverity.Warning));
        }
        catch (Exception ex)
        {
            logger.Error("Reports", $"The report {kind} could not be saved", ex);
            shell.Notify($"The report could not be saved: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            Saving = null;
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    public void OpenFolder()
    {
        Directory.CreateDirectory(Folder);
        OpenPath(Folder, Folder, problem => shell.Notify(problem, ToastSeverity.Warning));
    }

    private static (string Action, string Name, string Ending) FileOf(ReportKind kind) => kind switch
    {
        ReportKind.WebPage => ("ExportHtmlReport", "report", "html"),
        ReportKind.Pdf => ("ExportPdfReport", "short-report", "pdf"),
        ReportKind.Text => ("ExportPlainTextReport", "short-report", "txt"),
        ReportKind.Markdown => ("ExportMarkdownSummary", "short-report", "md"),
        ReportKind.AppsTable => ("ExportCsvInventory", "apps", "csv"),
        ReportKind.ShortForAi => ("ExportAiBriefJson", "ai-brief", "json"),
        ReportKind.EverythingForAi => ("ExportFullReportJson", "report", "json"),
        _ => ("ExportSupportBundleZip", "bundle", "zip")
    };

    private void Write(ReportKind kind, string path, DeviceScanSnapshot scan)
    {
        var data = DataOf(scan);
        if (kind == ReportKind.ForSupport)
        {
            ReportExporter.ExportSupportBundleZip(path, data, logger.ReadRecentEntries(ReportExporter.MaxBundleLogLines), scan.MachineName, scan.UserName);
            return;
        }

        if (kind == ReportKind.Pdf)
        {
            File.WriteAllBytes(path, ReportExporter.ExportPdfBytes(data));
            return;
        }

        File.WriteAllText(path, kind switch
        {
            ReportKind.WebPage => ReportExporter.ExportHtml(data),
            ReportKind.Text => ReportExporter.ExportPlainText(data),
            ReportKind.Markdown => ReportExporter.ExportMarkdownSummary(data),
            ReportKind.AppsTable => ReportExporter.ExportCsvInventory(data),
            ReportKind.ShortForAi => ReportExporter.ExportAiBriefJson(data),
            _ => ReportExporter.ExportJson(data)
        }, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    // Reports get the whole history, not only the entries that the app shows
    private ReportData DataOf(DeviceScanSnapshot scan) =>
        ReportData.Create(scan, db.GetRecentAuditEvents(int.MaxValue), _changes, hidesPersonalDetails(), UpdatePlanner.ForThisPc(scan, db));

    private void Remember(string action, string target)
    {
        db.AppendAudit(new AuditRecord { Source = "Reports", Action = action, Target = target, Reason = "The person asked for a report", Result = "Succeeded", VerificationStatus = "Verified" });
        shell.HistoryChanged();
    }
}
