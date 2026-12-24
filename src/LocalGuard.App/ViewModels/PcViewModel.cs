using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

/// <summary>The PC itself: its health, Windows' own repair tools, restore points and copies of drivers.</summary>
public sealed class PcViewModel(LocalGuardDb db, Shell shell)
{
    private Dictionary<BrokerActionId, ToolRun> _runs = ToolRun.ReadAll(db);

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public IReadOnlyList<DriverBackupRecord> DriverCopies { get; private set; } = db.GetDriverBackups(20);

    /// <summary>The tool that runs right now.</summary>
    public BrokerActionId? Running { get; private set; }

    public ToolRun? LastRun(BrokerActionId tool) => _runs.GetValueOrDefault(tool);

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        _runs = ToolRun.ReadAll(db);
        DriverCopies = db.GetDriverBackups(20);
        Tell();
    }

    public async Task RunToolAsync(BrokerActionId tool, string reason) => await RunAsync(tool, null, reason);

    private async Task<bool> RunAsync(BrokerActionId tool, string? target, string reason)
    {
        Running = tool;
        Tell();
        try
        {
            return (await shell.RunAsAdmin(tool, target, reason)).Succeeded;
        }
        finally
        {
            Running = null;
            _runs = ToolRun.ReadAll(db);
            Tell();
        }
    }

    public Task CheckAsAdministratorAsync() => RunToolAsync(BrokerActionId.CollectPrivilegedHardwareProbe, "Read what Windows shows only to administrators");

    public Task MakeRestorePointAsync() => RunToolAsync(BrokerActionId.CreateRestorePoint, "Restore point made by hand");

    public async Task SaveDriversAsync()
    {
        var id = $"drivers-{DateTime.UtcNow:yyyyMMdd-HHmmss}";
        if (!await RunAsync(BrokerActionId.ExportDriversBackup, id, "Copy of the installed drivers")) return;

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

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
