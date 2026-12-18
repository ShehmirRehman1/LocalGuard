using System.Globalization;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Linux;

public sealed class LinuxOsAndHardwareProvider : IOsAndHardwareProvider
{
    public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var os = new OsInfo
            {
                Platform = "Linux",
                Edition = ReadOsReleaseValue("PRETTY_NAME") ?? "Linux",
                Version = ReadOsReleaseValue("VERSION_ID") ?? Environment.OSVersion.Version.ToString(),
                Build = Environment.OSVersion.VersionString,
                PendingReboot = File.Exists("/var/run/reboot-required")
            };

            if (os.PendingReboot)
            {
                os.PendingRebootReasons.Add("/var/run/reboot-required present");
            }
            OsLifecycleEvaluator.Evaluate(os);

            var hw = new HardwareInfo
            {
                CpuName = ReadCpuModel(),
                TotalMemoryGb = ReadMemoryGb()
            };

            foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
            {
                var totalGb = Math.Round(drive.TotalSize / (1024.0 * 1024.0 * 1024.0), 1);
                var freeGb = Math.Round(drive.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 1);
                var isLowSpace = totalGb > 0 && (freeGb / totalGb < 0.10 || (freeGb / totalGb < 0.15 && freeGb < 20));
                hw.Disks.Add(new DiskHealthInfo
                {
                    Name = drive.Name,
                    MediaType = drive.DriveFormat,
                    IsLogicalVolume = true,
                    HealthStatusText = isLowSpace ? "Low Space" : "Healthy",
                    Status = isLowSpace ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
                    TotalSizeGb = totalGb,
                    FreeSpaceGb = freeGb
                });
            }

            return (os, hw);
        }, cancellationToken);
    }

    private static string? ReadOsReleaseValue(string key)
    {
        if (!File.Exists("/etc/os-release")) return null;
        foreach (var line in File.ReadAllLines("/etc/os-release"))
        {
            if (line.StartsWith(key + "=", StringComparison.Ordinal))
            {
                return line[(key.Length + 1)..].Trim().Trim('"');
            }
        }
        return null;
    }

    private static string ReadCpuModel()
    {
        if (!File.Exists("/proc/cpuinfo")) return string.Empty;
        foreach (var line in File.ReadAllLines("/proc/cpuinfo"))
        {
            if (line.StartsWith("model name", StringComparison.OrdinalIgnoreCase))
            {
                var idx = line.IndexOf(':');
                if (idx > 0) return line[(idx + 1)..].Trim();
            }
        }
        return string.Empty;
    }

    private static double ReadMemoryGb()
    {
        if (!File.Exists("/proc/meminfo")) return 0;
        foreach (var line in File.ReadAllLines("/proc/meminfo"))
        {
            if (line.StartsWith("MemTotal:", StringComparison.Ordinal))
            {
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2 && double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var kb))
                {
                    return Math.Round(kb / (1024.0 * 1024.0), 1);
                }
            }
        }
        return 0;
    }
}
