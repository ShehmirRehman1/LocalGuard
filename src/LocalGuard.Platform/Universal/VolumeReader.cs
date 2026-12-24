using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Universal;

/// <summary>Free space of the built-in drives. A drive that cannot be read is named instead of left out.</summary>
internal static class VolumeReader
{
    private const double BytesPerGb = 1024.0 * 1024.0 * 1024.0;

    public static void Read(HardwareInfo hardware, CheckScope check, Func<DriveInfo, string> name)
    {
        foreach (var volume in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))
        {
            try
            {
                if (volume.IsReady) hardware.Disks.Add(Describe(volume, name(volume)));
                else check.Partly($"The drive {volume.Name.TrimEnd('\\')} is locked or not ready, so its free space is unknown.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                RunContext.Log.Warn("Drives", $"Could not read the drive {volume.Name}", ex);
                check.Partly($"The drive {volume.Name.TrimEnd('\\')} could not be read, so its free space is unknown.");
            }
        }

        check.Found(hardware.Disks.Count);
    }

    private static DiskHealthInfo Describe(DriveInfo volume, string name)
    {
        var totalGb = Math.Round(volume.TotalSize / BytesPerGb, 1);
        var freeGb = Math.Round(volume.AvailableFreeSpace / BytesPerGb, 1);
        var isLowSpace = totalGb > 0 && (freeGb / totalGb < 0.10 || (freeGb / totalGb < 0.15 && freeGb < 20));
        return new DiskHealthInfo
        {
            Name = name,
            MediaType = volume.DriveFormat,
            IsLogicalVolume = true,
            HealthStatusText = isLowSpace ? "Low Space" : "Enough Space",
            Status = isLowSpace ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
            TotalSizeGb = totalGb,
            FreeSpaceGb = freeGb
        };
    }
}
