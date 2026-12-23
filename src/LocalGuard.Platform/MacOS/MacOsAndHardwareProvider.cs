using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.MacOS;

public sealed class MacOsAndHardwareProvider : IOsAndHardwareProvider
{
    public async Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken)
    {
        var os = new OsInfo { Platform = "macOS", Edition = "macOS" };
        var hw = new HardwareInfo { LogicalCores = Environment.ProcessorCount };

        await Task.WhenAll(
            Checks.RunAsync("os.identity", async _ =>
            {
                os.Version = await AskAsync("sw_vers", ["-productVersion"]).ConfigureAwait(false);
                os.Build = await AskAsync("sw_vers", ["-buildVersion"]).ConfigureAwait(false);
                OsLifecycleEvaluator.Evaluate(os);
            }),
            Checks.RunAsync("hardware.memory", async _ =>
                hw.TotalMemoryGb = Math.Round(ulong.Parse(await AskAsync("sysctl", ["-n", "hw.memsize"]).ConfigureAwait(false), System.Globalization.CultureInfo.InvariantCulture) / (1024.0 * 1024.0 * 1024.0), 1)),
            Checks.RunAsync("hardware.processor", async _ => hw.CpuName = await AskAsync("sysctl", ["-n", "machdep.cpu.brand_string"]).ConfigureAwait(false)),
            Checks.RunAsync("hardware.system", async _ =>
            {
                hw.Manufacturer = "Apple";
                using var doc = JsonDocument.Parse(await AskAsync("system_profiler", ["SPHardwareDataType", "-json"]).ConfigureAwait(false));
                hw.Model = doc.RootElement.GetProperty("SPHardwareDataType")[0].GetProperty("machine_model").GetString() ?? string.Empty;
            })).ConfigureAwait(false);
        Checks.Run("hardware.drives", check => VolumeReader.Read(hw, check, v => v.Name));
        return (os, hw);

        async Task<string> AskAsync(string command, string[] arguments)
        {
            var res = await ProcessRunner.RunAsync(command, arguments, 15000, cancellationToken).ConfigureAwait(false);
            return res is { Started: true, TimedOut: false, ExitCode: 0 } && res.StdOut.Trim() is { Length: > 0 } answer
                ? answer
                : throw new IOException($"{command} gave no answer: {ProcessRunner.Describe(res)}");
        }
    }
}
