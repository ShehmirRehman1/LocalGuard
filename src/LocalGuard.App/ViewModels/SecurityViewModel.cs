using LocalGuard.App.Pages;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Windows;

namespace LocalGuard.App.ViewModels;

/// <summary>Protection of Windows, known holes and what starts by itself. It switches protections on and puts them back.</summary>
/// <param name="change">Asks, runs one action of the administrator helper and scans again. The third value is what an undo puts back.</param>
public sealed class SecurityViewModel(LocalAdvisoryService advisories, LocalGuardDb db, Shell shell, Func<BrokerActionId, string?, string?, string, Task<BrokerResult>> change)
{
    private Dictionary<BrokerActionId, ToolRun> _runs = ToolRun.ReadAll(db);

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }
    public SecurityPosture Posture => Scan?.SecurityPosture ?? new SecurityPosture();

    /// <summary>The last malware scan that LocalGuard started.</summary>
    public ToolRun? LastMalwareScan => _runs.GetValueOrDefault(BrokerActionId.DefenderQuickScan);
    public ToolRun? LastDefenderUpdate => _runs.GetValueOrDefault(BrokerActionId.DefenderUpdateSignatures);

    public void UpdateFromSnapshot(DeviceScanSnapshot scan)
    {
        Scan = scan;
        Tell();
    }

    /// <summary>LocalGuard changed this and knows the old value.</summary>
    public bool CanUndo(string? protection) => protection is not null && db.GetProtectionUndo(protection) is not null;

    /// <summary>Keeps the old value of a protection, so that Undo can put it back.</summary>
    internal void Remember(string id, int? value) => db.SaveProtectionUndo(id, value);

    /// <summary>The change did not happen, so there is nothing to undo.</summary>
    internal void Forget(string id) => db.RemoveProtectionUndo(id);

    public Task FixAsync(SecurityCheckResult check)
    {
        ArgumentNullException.ThrowIfNull(check);
        return check.SuggestedBrokerAction is not { } action ? Task.CompletedTask
            : check.ProtectionId is { } protection ? TurnOnAsync(protection, check.CurrentValue)
            : RunAsync(action, check.Title);
    }

    public Task ScanForMalwareAsync() => RunAsync(BrokerActionId.DefenderQuickScan, "Scan for malware with Microsoft Defender");

    public Task UpdateDefenderAsync() => RunAsync(BrokerActionId.DefenderUpdateSignatures, "Newest list of known malware for Microsoft Defender");

    public Task CheckAsAdministratorAsync() => RunAsync(BrokerActionId.CollectPrivilegedHardwareProbe, "Read what Windows shows only to administrators");

    public Task OnlyWriteDownAsync() => RunAsync(BrokerActionId.EnableCoreDefenderAsrAudit, "Attack rules of Defender that only write down");

    public Task TurnOnAsync(string id, int? currentValue) => ChangeAsync(id, async setting =>
    {
        // Saved before the change, so a crash in between can never lose the old value
        Remember(id, currentValue);
        if (await change(BrokerActionId.ProtectionTurnOn, id, null, $"Turn on: {setting.Title}") is { Succeeded: false, IsAnswerMissing: false }) Forget(id);
    });

    public Task UndoAsync(string id) => ChangeAsync(id, async setting =>
    {
        if (db.GetProtectionUndo(id) is not { } previous) return;
        if ((await change(BrokerActionId.ProtectionUndo, id, previous, $"Undo: {setting.Title}")).Succeeded) db.RemoveProtectionUndo(id);
    });

    public Task UpdateHoleListAsync() => LookUpAsync("RefreshSecurityList", "The person updated the list of known holes", "Downloading the list of known holes…", async () =>
    {
        var (isDone, message) = await advisories.HoleFeed.RefreshAsync();
        return (isDone, message);
    });

    public Task CheckPackagesOnlineAsync() => LookUpAsync("RefreshOsv", "The person checked developer packages online", "Asking osv.dev about developer packages…", async () =>
    {
        if (Scan is null) return (false, "Scan the PC first, so that LocalGuard knows the packages.");
        var (isDone, _, message) = await advisories.RefreshOsvAdvisoriesAsync(Scan.SoftwareInventory);
        return (isDone, message);
    });

    public void OpenFolderOf(string command)
    {
        var folder = Path.GetDirectoryName(FileOf(command));
        if (folder?.StartsWith(@"\\", StringComparison.Ordinal) == true)
        {
            // Only looking at such a folder would already sign in to the other computer
            shell.Notify($"This program is on another computer ({folder}), so LocalGuard does not open its folder.", ToastSeverity.Warning);
            return;
        }

        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) shell.Notify("Its folder is no longer there.", ToastSeverity.Warning);
        else if (!ShellLauncher.OpenLocalPath(folder, folder, mustBeDirectory: true, out var error)) shell.Notify($"The folder could not be opened. {error}", ToastSeverity.Error);
    }

    internal static string FileOf(string command) => OperatingSystem.IsWindows() ? StartCommand.Program(command, Environment.SystemDirectory) : command.Trim().Split(' ')[0].Trim('"');

    private async Task RunAsync(BrokerActionId action, string reason)
    {
        try
        {
            await change(action, null, null, reason);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "A security action failed", ex);
            shell.Notify($"This did not work: {ex.Message}", ToastSeverity.Error);
        }

        Tell();
    }

    private async Task ChangeAsync(string id, Func<ProtectionSetting, Task> how)
    {
        if (ProtectionCatalog.Find(id) is not { } setting) return;
        try
        {
            await how(setting);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "A protection could not be changed", ex);
            shell.Notify($"The protection was not changed: {ex.Message}", ToastSeverity.Error);
        }

        Tell();
    }

    private async Task LookUpAsync(string action, string reason, string doing, Func<Task<(bool IsDone, string Message)>> look)
    {
        if (!shell.TryBegin()) return;
        shell.Say(doing);
        try
        {
            var (isDone, message) = await look();
            db.AppendAudit(new AuditRecord { Source = "Advisories", Action = action, Target = "Known holes", Reason = reason, Result = isDone ? "Succeeded" : "Failed", Details = message });
            if (isDone && Scan is { } scan)
            {
                advisories.ApplyTo(scan.SecurityPosture, scan.SoftwareInventory, scan.OsInfo, scan.Updates);
                db.RecordHoles(scan.SecurityPosture, scan.Coverage, DateTimeOffset.UtcNow);
            }

            shell.HistoryChanged();
            shell.Notify(message, isDone ? ToastSeverity.Success : ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "The known holes could not be looked up", ex);
            shell.Notify($"This did not work: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            shell.End();
        }

        Tell();
    }

    private void Tell()
    {
        _runs = ToolRun.ReadAll(db);
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
