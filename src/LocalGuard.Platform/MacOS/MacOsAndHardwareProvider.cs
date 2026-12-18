using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.MacOS;

public sealed class MacOsAndHardwareProvider : IOsAndHardwareProvider
{
    public async Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken)
    {
        var os = new OsInfo { Platform = "macOS", Edition = "macOS" };
        var hw = new HardwareInfo();

        var verTask = ProcessRunner.RunAsync("sw_vers", ["-productVersion"], 5000, cancellationToken);
        var buildTask = ProcessRunner.RunAsync("sw_vers", ["-buildVersion"], 5000, cancellationToken);
        var profTask = ProcessRunner.RunAsync("system_profiler", ["SPHardwareDataType", "-json"], 15000, cancellationToken);
        var memTask = ProcessRunner.RunAsync("sysctl", ["-n", "hw.memsize"], 5000, cancellationToken);

        await Task.WhenAll(verTask, buildTask, profTask, memTask).ConfigureAwait(false);

        var ver = await verTask.ConfigureAwait(false);
        var build = await buildTask.ConfigureAwait(false);
        if (ver.ExitCode == 0) os.Version = ver.StdOut.Trim();
        if (build.ExitCode == 0) os.Build = build.StdOut.Trim();
        OsLifecycleEvaluator.Evaluate(os);

        var mem = await memTask.ConfigureAwait(false);
        if (mem.ExitCode == 0 && ulong.TryParse(mem.StdOut.Trim(), out var memBytes))
        {
            hw.TotalMemoryGb = Math.Round(memBytes / (1024.0 * 1024.0 * 1024.0), 1);
        }

        var prof = await profTask.ConfigureAwait(false);
        if (prof.ExitCode == 0 && !string.IsNullOrWhiteSpace(prof.StdOut))
        {
            try
            {
                using var doc = JsonDocument.Parse(prof.StdOut);
                if (doc.RootElement.TryGetProperty("SPHardwareDataType", out var arr) && arr.GetArrayLength() > 0)
                {
                    var item = arr[0];
                    hw.Manufacturer = "Apple";
                    hw.Model = item.TryGetProperty("machine_model", out var m) ? m.GetString() ?? string.Empty : string.Empty;
                    hw.CpuName = item.TryGetProperty("chip_type", out var chip)
                        ? chip.GetString() ?? string.Empty
                        : (item.TryGetProperty("cpu_type", out var cpu) ? cpu.GetString() ?? string.Empty : string.Empty);
                }
            }
            catch (Exception ex)
            {
                // Best-effort macOS hardware profiler probe
                System.Diagnostics.Debug.WriteLine(ex.Message);
            }
        }

        foreach (var drive in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
        {
            var totalGb = Math.Round(drive.TotalSize / (1024.0 * 1024.0 * 1024.0), 1);
            var freeGb = Math.Round(drive.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 1);
            hw.Disks.Add(new DiskHealthInfo
            {
                Name = drive.Name,
                MediaType = drive.DriveFormat,
                IsLogicalVolume = true,
                HealthStatusText = "Healthy",
                Status = HealthStatus.Healthy,
                TotalSizeGb = totalGb,
                FreeSpaceGb = freeGb
            });
        }

        return (os, hw);
    }
}
