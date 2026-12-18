using System.Management;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsRecoveryProvider(ILocalGuardLogger? logger = null) : IRecoveryProvider
{
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;

    public async Task<RecoveryInfo> CollectAsync(CancellationToken cancellationToken)
    {
        var info = new RecoveryInfo();

        await Task.Run(() =>
        {
            int? disableSrVal = null;
            int? rpSessionInterval = null;
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore");
                if (key is not null)
                {
                    var disableObj = key.GetValue("DisableSR");
                    if (disableObj is not null)
                    {
                        disableSrVal = Convert.ToInt32(disableObj, System.Globalization.CultureInfo.InvariantCulture);
                    }
                    var rpObj = key.GetValue("RPSessionInterval");
                    if (rpObj is not null)
                    {
                        rpSessionInterval = Convert.ToInt32(rpObj, System.Globalization.CultureInfo.InvariantCulture);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Warn("WindowsRecovery", "Could not read SystemRestore DisableSR registry key", ex);
            }

            try
            {
                var scope = new ManagementScope(@"\\.\root\default");
                using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(
                    "SELECT SequenceNumber, Description, CreationTime, RestorePointType FROM SystemRestore"));
                using var results = searcher.Get();
                foreach (ManagementObject obj in results)
                {
                    using (obj)
                    {
                        var seq = long.TryParse(obj["SequenceNumber"]?.ToString(), out var s) ? s : 0;
                        var desc = obj["Description"]?.ToString()?.Trim() ?? "Restore Point";
                        var created = DateTimeOffset.UtcNow;
                        var rawTime = obj["CreationTime"]?.ToString();
                        if (!string.IsNullOrWhiteSpace(rawTime))
                        {
                            try { created = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(rawTime)).ToUniversalTime(); }
                            catch (Exception ex) { _logger.Warn("WindowsRecovery", $"Failed parsing restore point CreationTime '{rawTime}'", ex); }
                        }
                        info.RestorePoints.Add(new RestorePointInfo
                        {
                            SequenceNumber = seq,
                            Description = desc,
                            CreationTimeUtc = created,
                            Type = obj["RestorePointType"]?.ToString() ?? string.Empty
                        });
                    }
                }

                info.RestorePoints = info.RestorePoints.OrderByDescending(r => r.CreationTimeUtc).ToList();
            }
            catch (Exception ex)
            {
                // Reading SystemRestore WMI often requires admin; keep graceful summary
                _logger.Warn("WindowsRecovery", "SystemRestore WMI enumeration unavailable in current privilege context", ex);
            }

            if (disableSrVal == 1)
            {
                info.SystemRestoreEnabled = false;
                info.SystemRestoreSummary = "Disabled in Windows SystemRestore registry (DisableSR=1).";
            }
            else if (info.RestorePoints.Count > 0 || (rpSessionInterval is > 0))
            {
                info.SystemRestoreEnabled = true;
                info.SystemRestoreSummary = info.RestorePoints.Count > 0
                    ? $"System Restore is active ({info.RestorePoints.Count} restore point(s) available)."
                    : "System Restore protection schedule is active; listing restore points requires administrator access.";
            }
            else
            {
                info.SystemRestoreEnabled = null;
                info.SystemRestoreSummary = "System Restore policy not disabled, but active protection status requires elevation or drive verification.";
            }
        }, cancellationToken).ConfigureAwait(false);

        var sched = await ProcessRunner.RunAsync("schtasks.exe", ["/query", "/TN", @"\LocalGuard\ScheduledScan", "/FO", "LIST"], 8000, cancellationToken).ConfigureAwait(false);
        if (sched.Started && sched.ExitCode == 0)
        {
            info.ScheduledScanEnabled = true;
            info.ScheduledScanSummary = "Weekly automated local scan is scheduled (Task: \\LocalGuard\\ScheduledScan).";
        }
        else
        {
            info.ScheduledScanEnabled = false;
            info.ScheduledScanSummary = "No scheduled automated LocalGuard task configured.";
        }

        return info;
    }
}
