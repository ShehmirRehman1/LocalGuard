using System.Globalization;
using LocalGuard.Core.Updates;

namespace LocalGuard.Broker;

/// <summary>Fixed PowerShell scripts run by the broker. Only values validated by <see cref="BrokerRequestRules"/> are inserted.</summary>
internal static class BrokerScripts
{
    /// <summary>Eight Defender attack rules that only record what they would block. A rule that already does something, such as blocking, stays as it is.</summary>
    public const string AuditAttackRules =
        "$ErrorActionPreference = 'Stop'; " +
        "$ids = @('BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550','D4F940AB-401B-4EFC-AADC-AD5F3C50688A','3B576869-A4EC-4529-8536-B80A7769E899','5BEB7EFE-FD9A-4556-801D-275E5FFC04CC','9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2','D1E49AAC-8F56-4280-B9BA-993A6D77406C','E6DB77E5-3DF2-4CF1-B95A-636979351E5B','56A863A9-875E-4185-98A7-B882C64B5CE5'); " +
        "$now = Get-MpPreference; $on = @(); " +
        "for ($i = 0; $i -lt @($now.AttackSurfaceReductionRules_Ids).Count; $i++) { if (@($now.AttackSurfaceReductionRules_Actions)[$i] -in 1, 2, 6) { $on += @($now.AttackSurfaceReductionRules_Ids)[$i] } }; " +
        "$new = @($ids | Where-Object { $on -notcontains $_ }); " +
        "if ($new.Count -gt 0) { Add-MpPreference -AttackSurfaceReductionRules_Ids $new -AttackSurfaceReductionRules_Actions @($new | ForEach-Object { 'AuditMode' }) }; " +
        "Write-Output \"Rules that now record what they would block: $($new.Count). $($ids.Count - $new.Count) were already on and stay as they are.\"";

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

    /// <param name="check">CheckHealth or ScanHealth. The state is printed as Healthy, Repairable or NonRepairable in every language.</param>
    public static string ImageState(string check) => $"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; [string](Repair-WindowsImage -Online -{check}).ImageHealthState";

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
