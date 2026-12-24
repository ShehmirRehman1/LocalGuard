using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class FlatpakAdapter : BasePackageAdapter
{
    public FlatpakAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "Flatpak";
    public override string DisplayName => "Flatpak";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "flatpak";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsLinux();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("flatpak", ["list", "--app", "--columns=name,application,version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Split('\t');
            if (parts.Length >= 2)
            {
                result.Applications.Add(new InstalledApplication
                {
                    Name = parts[0].Trim(),
                    PackageId = parts[1].Trim(),
                    Version = parts.Length >= 3 ? parts[2].Trim() : string.Empty,
                    Source = Id
                });
            }
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("flatpak", ["remote-ls", "--updates", "--columns=name,application,version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Flatpak", res) is { } failure) return FailedCheck(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Split('\t');
            if (parts.Length >= 2)
            {
                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = parts[0].Trim(),
                    Id = parts[1].Trim(),
                    CurrentVersion = "Installed",
                    AvailableVersion = parts.Length >= 3 ? parts[2].Trim() : "Available",
                    Source = Id
                });
            }
        }
        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Flatpak app ID", item.Id))
            : RunProcessExecutionAsync("flatpak", ["update", "-y", "--", item.Id.Trim()], $"flatpak update {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Flatpak app ID", packageId))
            : RunProcessExecutionAsync("flatpak", ["uninstall", "-y", "--", packageId.Trim()], $"flatpak uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("flatpak", ["info", "--", packageId.Trim()], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
