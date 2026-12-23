using System.Globalization;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Linux;

public sealed class LinuxOsAndHardwareProvider : IOsAndHardwareProvider
{
    public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken) => Task.Run(() =>
    {
        var os = new OsInfo { Platform = "Linux", Edition = "Linux", Version = Environment.OSVersion.Version.ToString(), Build = Environment.OSVersion.VersionString };
        var hw = new HardwareInfo();

        Checks.Run("os.identity", _ =>
        {
            var lines = File.ReadAllLines("/etc/os-release");
            os.Edition = ReadValue(lines, "PRETTY_NAME", '=') ?? os.Edition;
            os.Version = ReadValue(lines, "VERSION_ID", '=') ?? os.Version;
            OsLifecycleEvaluator.Evaluate(os);
        });
        Checks.Run("os.restart", check =>
        {
            // Only Debian and its relatives leave this mark
            if (!Directory.Exists("/etc/apt") && !File.Exists("/var/run/reboot-required"))
            {
                check.CouldNotCheck("This Linux version does not say whether a restart is waiting.");
                return;
            }

            os.PendingReboot = File.Exists("/var/run/reboot-required");
            if (os.PendingReboot == true) os.PendingRebootReasons.Add("/var/run/reboot-required present");
        });
        Checks.Run("hardware.processor", check =>
        {
            hw.LogicalCores = Environment.ProcessorCount;
            hw.CpuName = ReadValue(File.ReadAllLines("/proc/cpuinfo"), "model name", ':') ?? string.Empty;
            if (hw.CpuName.Length == 0) check.Partly("Linux does not give a name for this processor.");
        });
        Checks.Run("hardware.memory", check =>
        {
            var lines = File.ReadAllLines("/proc/meminfo");
            hw.TotalMemoryGb = ParseMemoryGb(ReadValue(lines, "MemTotal", ':'));
            hw.AvailableMemoryGb = ParseMemoryGb(ReadValue(lines, "MemAvailable", ':'));
            if (hw.TotalMemoryGb is null) check.CouldNotCheck("The size of the memory could not be read.");
        });
        Checks.Run("hardware.drives", check => VolumeReader.Read(hw, check, v => v.Name));
        return (os, hw);
    }, cancellationToken);

    /// <summary>The value after <paramref name="key"/>, or null when it is not there.</summary>
    public static string? ReadValue(IEnumerable<string> lines, string key, char separator) => lines
        .Select(line => line.Split(separator, 2))
        .Where(parts => parts.Length == 2 && parts[0].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
        .Select(parts => parts[1].Trim().Trim('"'))
        .FirstOrDefault(value => value.Length > 0);

    /// <summary>Reads a value such as "16316412 kB". Null when it is no number, never 0.</summary>
    public static double? ParseMemoryGb(string? value) =>
        double.TryParse(value?.Split(' ')[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var kb) && kb > 0 ? Math.Round(kb / (1024.0 * 1024.0), 1) : null;
}
