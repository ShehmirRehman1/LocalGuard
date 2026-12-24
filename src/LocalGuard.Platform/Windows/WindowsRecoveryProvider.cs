using LocalGuard.Core.Guide;
using System.Management;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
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

        await Task.Run(() => Checks.Run("recovery.restore-points", check =>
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
                var points = new List<RestorePointInfo>();
                foreach (ManagementObject obj in results)
                {
                    using (obj)
                    {
                        var seq = long.TryParse(obj["SequenceNumber"]?.ToString(), out var s) ? s : 0;
                        var desc = obj["Description"]?.ToString()?.Trim() ?? "Restore Point";
                        DateTimeOffset? created = null;
                        var rawTime = obj["CreationTime"]?.ToString();
                        if (!string.IsNullOrWhiteSpace(rawTime))
                        {
                            try { created = new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(rawTime)).ToUniversalTime(); }
                            catch (Exception ex) { _logger.Warn("WindowsRecovery", $"Failed parsing restore point CreationTime '{rawTime}'", ex); }
                        }
                        points.Add(new RestorePointInfo
                        {
                            SequenceNumber = seq,
                            Description = desc,
                            CreationTimeUtc = created,
                            Type = obj["RestorePointType"]?.ToString() ?? string.Empty
                        });
                    }
                }

                info.RestorePoints = [.. points.OrderByDescending(r => r.CreationTimeUtc)];
                check.Found(points.Count);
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
            else if (info.RestorePoints is { Count: > 0 })
            {
                info.SystemRestoreEnabled = true;
                info.SystemRestoreSummary = $"System Restore is on. {Words.Count(info.RestorePoints.Count, "restore point")} available.";
            }
            else if (info.RestorePoints is not null)
            {
                info.SystemRestoreEnabled = null;
                info.SystemRestoreSummary = "There are no restore points. System Restore is not switched off by a policy, but it may be off for this drive.";
            }
            else
            {
                info.SystemRestoreEnabled = rpSessionInterval is > 0 ? true : null;
                info.SystemRestoreSummary = "Windows shows restore points only to an administrator, so it is unknown whether any exist.";
            }
        }), cancellationToken).ConfigureAwait(false);

        await Checks.RunAsync("recovery.schedule", check => ReadScheduleAsync(info, check, cancellationToken)).ConfigureAwait(false);
        return info;
    }

    private static async Task ReadScheduleAsync(RecoveryInfo info, CheckScope check, CancellationToken cancellationToken)
    {
        List<PlannedRun> runs = [];
        foreach (var (name, installs) in new[] { ("ScheduledScan", false), ("AutoUpdate", true) })
        {
            var task = await ProcessRunner.RunAsync("schtasks.exe", ["/query", "/TN", $@"\LocalGuard\{name}", "/XML"], 8000, cancellationToken).ConfigureAwait(false);
            if (!task.Started || task.TimedOut)
            {
                check.CouldNotCheck($"The Windows task list could not be asked ({ProcessRunner.Describe(task)}).");
                return;
            }

            if (task.ExitCode != 0) continue; // there is no such task
            if (PlannedRunReader.Read(task.StdOut, installs) is not { } read)
            {
                check.CouldNotCheck($"The time of the Windows task {name} could not be read.");
                return;
            }

            if (read.IsOn) runs.Add(read.Run);
        }

        info.PlannedRuns = runs;
    }
}
