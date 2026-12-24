using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>The last run of one of Windows' own tools.</summary>
/// <param name="Summary">In one sentence. Empty when there was none.</param>
/// <param name="Output">What Windows printed.</param>
public sealed record ToolRun(DateTimeOffset When, bool Succeeded, string Summary, string Output);

/// <summary>The PC itself: its health, Windows' own repair tools, restore points and copies of drivers.</summary>
public sealed class PcViewModel(LocalGuardDb db, Shell shell)
{
    private Dictionary<BrokerActionId, ToolRun> _runs = ReadRuns(db);

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public IReadOnlyList<DriverBackupRecord> DriverCopies { get; private set; } = db.GetDriverBackups(20);

    /// <summary>The tool that runs right now.</summary>
    public BrokerActionId? Running { get; private set; }

    public ToolRun? LastRun(BrokerActionId tool) => _runs.GetValueOrDefault(tool);

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        _runs = ReadRuns(db);
        DriverCopies = db.GetDriverBackups(20);
        Tell();
    }

    public async Task<bool> RunToolAsync(BrokerActionId tool, string reason)
    {
        Running = tool;
        Tell();
        try
        {
            return (await shell.RunAsAdmin(tool, null, reason)).Succeeded;
        }
        finally
        {
            Running = null;
            _runs = ReadRuns(db);
            Tell();
        }
    }

    public Task CheckAsAdministratorAsync() => RunToolAsync(BrokerActionId.CollectPrivilegedHardwareProbe, "Read what Windows shows only to administrators");

    public Task MakeRestorePointAsync() => RunToolAsync(BrokerActionId.CreateRestorePoint, "Restore point made by hand");

    public async Task SaveDriversAsync()
    {
        var id = $"drivers-{DateTime.UtcNow:yyyyMMdd-HHmmss}";
        var result = await shell.RunAsAdmin(BrokerActionId.ExportDriversBackup, id, "Copy of the installed drivers");
        if (!result.Succeeded) return;

        var folder = Path.Combine(DriversFolder, id);
        if (!Directory.Exists(folder))
        {
            shell.Notify("Windows reported success, but the folder with the drivers is not there.", ToastSeverity.Error);
            return;
        }

        int? count = null;
        try
        {
            count = Directory.EnumerateFiles(folder, "*.inf", SearchOption.AllDirectories).Count();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Drivers", "The drivers in the new folder could not be counted", ex);
        }

        db.SaveDriverBackupRecord(new DriverBackupRecord
        {
            Id = id, CreatedUtc = DateTimeOffset.UtcNow, BackupPath = folder, DriverCount = count,
            Notes = count switch { null => "Its files could not be counted.", 0 => "There is no driver in it.", _ => string.Empty }
        });
        DriverCopies = db.GetDriverBackups(20);
        shell.HistoryChanged();
        Tell();
    }

    private static string DriversFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LocalGuard", "driver-backups");

    // The record of what LocalGuard did is the only memory, so a page never says something else than the record
    private static Dictionary<BrokerActionId, ToolRun> ReadRuns(LocalGuardDb db)
    {
        Dictionary<BrokerActionId, ToolRun> runs = [];
        foreach (var record in db.GetLastOfEachAction(BrokerClient.PermissionRefused))
        {
            if (!Enum.TryParse<BrokerActionId>(record.Action, out var tool)) continue;
            var parts = record.Details.Split('\n', 2);
            runs[tool] = new ToolRun(record.TimestampUtc, record.Result == "Succeeded", parts[0].Trim(), parts.Length > 1 ? parts[1].Trim() : string.Empty);
        }

        return runs;
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
