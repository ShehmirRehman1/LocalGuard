using LocalGuard.Core.Guide;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class WslAdapter : BasePackageAdapter
{
    public WslAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "WSL";
    public override string DisplayName => "Windows Subsystem for Linux (WSL)";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "wsl.exe";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("wsl.exe", ["--list", "--verbose"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (!res.Started || res.TimedOut) return FailedDiscovery($"WSL did not answer ({ProcessRunner.Describe(res)}).");
        if (res.ExitCode != 0) return result; // WSL is there, but no Linux is installed in it

        foreach (var distro in ParseWslVerboseOutput(res.StdOut))
        {
            result.Applications.Add(new InstalledApplication
            {
                Name = $"WSL: {distro.Name}",
                PackageId = distro.Name,
                Version = $"WSL{distro.Version} ({distro.State})",
                Source = Id
            });
        }

        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };

        var listRes = await ProcessRunner.RunAsync("wsl.exe", ["--list", "--verbose"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (!listRes.Started || listRes.TimedOut) return FailedCheck($"WSL did not answer ({ProcessRunner.Describe(listRes)}).");
        if (listRes.ExitCode != 0) return result; // WSL is there, but no Linux is installed in it

        var distros = ParseWslVerboseOutput(listRes.StdOut);
        var running = distros.Where(d => d.State.Equals("Running", StringComparison.OrdinalIgnoreCase)).ToList();
        if (running.Count < distros.Count) RunContext.Current?.Check?.Limit($"Linux systems that are not running were not asked, because asking would start them: {distros.Count - running.Count}.");
        if (running.Count > 0) RunContext.Current?.Check?.Limit("A Linux system compares with its own list of packages, which can be old.");
        foreach (var distro in running)
        {
            if (!IsSafePackageId(distro.Name)) continue;
            if (await CountUpdatesAsync(distro.Name, ct).ConfigureAwait(false) is not { } count) continue;

            if (count > 0)
            {
                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = $"WSL Linux Packages ({distro.Name})",
                    Id = distro.Name,
                    CurrentVersion = $"WSL{distro.Version} ({distro.State})",
                    AvailableVersion = Words.Count(count, "newer package"),
                    Source = Id,
                    RequiresElevation = true,
                    SuggestedBrokerAction = BrokerActionId.WslDistroUpdate
                });
            }
        }

        return result;
    }

    /// <summary>Null when the Linux system does not answer.</summary>
    private static async Task<int?> CountUpdatesAsync(string distro, CancellationToken ct)
    {
        var probe = await ProcessRunner.RunAsync(
            "wsl.exe",
            ["-d", distro, "--", "sh", "-c",
             "if command -v apt-get >/dev/null 2>&1; then apt list --upgradable 2>/dev/null | grep -c '\\[upgradable'; " +
             "elif command -v dnf >/dev/null 2>&1; then dnf check-update -q 2>/dev/null | grep -c .; " +
             "elif command -v pacman >/dev/null 2>&1; then pacman -Qu 2>/dev/null | grep -c .; else echo 0; fi"],
            12000,
            ct).ConfigureAwait(false);

        // The last command counts lines and answers 1 when there are none
        if (probe.Started && !probe.TimedOut && int.TryParse(probe.StdOut.Replace("\0", "").Trim(), out var count)) return count;
        RunContext.Current?.Check?.Partly($"The Linux system {distro} did not answer ({ProcessRunner.Describe(probe)}).");
        return null;
    }

    /// <summary>The version of a Linux system never changes by an update, so its own list of updates is asked again.</summary>
    public override async Task<bool?> ConfirmUpdateInstalledAsync(string packageId, CancellationToken ct) =>
        IsSafePackageId(packageId) && await CountUpdatesAsync(packageId, ct).ConfigureAwait(false) is { } left ? left == 0 : null;

    public static List<WslDistroInfo> ParseWslVerboseOutput(string rawOutput)
    {
        var distros = new List<WslDistroInfo>();
        var clean = rawOutput.Replace("\uFEFF", string.Empty).Replace("\0", string.Empty);
        var lines = clean.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        foreach (var raw in lines.Skip(1))
        {
            var line = raw.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;
            var isDefault = line.StartsWith('*');
            line = line.TrimStart('*', ' ');
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 3)
            {
                distros.Add(new WslDistroInfo
                {
                    Name = parts[0],
                    State = parts[1],
                    Version = parts[2],
                    IsDefault = isDefault
                });
            }
        }
        return distros;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        var isGlobal = string.IsNullOrWhiteSpace(item.Id) || item.Id.Equals("WSL", StringComparison.OrdinalIgnoreCase);
        if (!isGlobal && !IsSafePackageId(item.Id))
        {
            return Task.FromResult(InvalidTargetResult("WSL distro name", item.Id));
        }

        return RunSingleBrokerStepAsync(
            broker,
            isGlobal ? BrokerActionId.WslUpdate : BrokerActionId.WslDistroUpdate,
            isGlobal ? null : item.Id.Trim(),
            null,
            $"Update {item.Name}",
            $"Update WSL ({item.Id})",
            onOutputLine,
            ct);
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var res = await ProcessRunner.RunAsync("wsl.exe", ["--status"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
