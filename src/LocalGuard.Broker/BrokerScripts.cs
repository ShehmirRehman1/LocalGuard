using System.Globalization;
using LocalGuard.Core.Updates;

namespace LocalGuard.Broker;

/// <summary>Fixed PowerShell scripts run by the broker. Only values validated by <see cref="BrokerRequestRules"/> are inserted.</summary>
internal static class BrokerScripts
{
    /// <param name="updateId">A single Windows Update GUID, or null to install every pending software update.</param>
    public static string BuildWindowsUpdateInstall(string? updateId) => BuildInstall(WindowsUpdateCriteria.Software, updateId);

    /// <summary>Installs one driver. There is deliberately no way to ask for every driver at once.</summary>
    public static string BuildDriverInstall(string updateId)
    {
        ArgumentNullException.ThrowIfNull(updateId);
        return BuildInstall(WindowsUpdateCriteria.Drivers, updateId);
    }

    private static string BuildInstall(string criteria, string? updateId)
    {
        var target = updateId is null ? string.Empty : Guid.ParseExact(updateId, "D").ToString("D");
        return
            $"$target = '{target}'; " +
            "$s = New-Object -ComObject Microsoft.Update.Session; " +
            $"$found = $s.CreateUpdateSearcher().Search(\"{criteria}\").Updates; " +
            "$u = New-Object -ComObject Microsoft.Update.UpdateColl; " +
            "foreach ($x in $found) { if ($target -eq '' -or $x.Identity.UpdateID -eq $target) { if (-not $x.EulaAccepted) { $x.AcceptEula() }; [void]$u.Add($x) } }; " +
            "if ($u.Count -eq 0) { if ($target -eq '') { Write-Output 'No pending Windows Updates.'; exit 0 }; Write-Output 'The selected Windows Update is no longer pending.'; exit 1 }; " +
            "$dl = $s.CreateUpdateDownloader(); $dl.Updates = $u; [void]$dl.Download(); " +
            "$inst = $s.CreateUpdateInstaller(); $inst.Updates = $u; $res = $inst.Install(); " +
            "Write-Output \"ResultCode=$($res.ResultCode) RebootRequired=$($res.RebootRequired)\"; " +
            // OperationResultCode: 2 = succeeded; 3 = succeeded with errors, meaning at least one update did not install
            "if ($res.ResultCode -ne 2) { exit 1 }; if ($res.RebootRequired) { exit 3010 }; exit 0";
    }

    /// <summary>
    /// Windows silently skips a new restore point when one was made in the last 24 hours, so that case is accepted only
    /// when such a recent restore point really exists.
    /// </summary>
    public static string BuildCreateRestorePoint(DateTime now) =>
        "$ErrorActionPreference = 'Stop'; " +
        "function Get-Latest { Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Sort-Object SequenceNumber | Select-Object -Last 1 }; " +
        "$before = Get-Latest; " +
        $"try {{ Checkpoint-Computer -Description 'LocalGuard {now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}' -RestorePointType MODIFY_SETTINGS -WarningAction SilentlyContinue }} " +
        "catch { if ($_.FullyQualifiedErrorId -like 'ServiceDisabled*') { Write-Output 'System Protection is turned off in Windows, so no restore point can be made.' } else { Write-Output $_.Exception.Message }; exit 1 }; " +
        "$after = Get-Latest; " +
        "if (-not $after) { Write-Output 'No restore point exists after the request.'; exit 1 }; " +
        "if ($before -and $after.SequenceNumber -eq $before.SequenceNumber) { " +
        "$made = [Management.ManagementDateTimeConverter]::ToDateTime($after.CreationTime); " +
        "if (((Get-Date) - $made).TotalHours -gt 24) { Write-Output 'Windows did not create a new restore point.'; exit 1 }; " +
        "Write-Output \"Using the restore point made at $made (Windows allows one per day).\"; exit 0 }; " +
        "Write-Output 'Restore point created.'; exit 0";
}
