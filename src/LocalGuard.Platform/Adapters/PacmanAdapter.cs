using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class PacmanAdapter : BasePackageAdapter
{
    public PacmanAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "pacman";
    public override string DisplayName => "Arch pacman";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "pacman";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsLinux();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("pacman", ["-Q"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
                result.Applications.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[1], Source = Id });
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("pacman", ["-Qu"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // pacman exits 1 with no output when nothing is outdated
        if (res is { Started: true, TimedOut: false, ExitCode: 1 } && string.IsNullOrWhiteSpace(res.StdOut + res.StdErr)) return result;
        if (DescribeCheckFailure("pacman", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParsePacmanQu(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParsePacmanQu(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 4 && parts[2] == "->")
            {
                items.Add(new PendingUpdateItem
                {
                    Name = parts[0],
                    Id = parts[0],
                    CurrentVersion = parts[1],
                    AvailableVersion = parts[3],
                    Source = "pacman",
                    RequiresElevation = true,
                    SuggestedBrokerAction = BrokerActionId.PacmanUpgradePackage
                });
            }
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("pacman package ID", item.Id))
            : RunSingleBrokerStepAsync(broker, BrokerActionId.PacmanUpgradePackage, item.Id.Trim(), null, $"pacman -S {item.Id.Trim()}", $"Upgrade {item.Id.Trim()} via pacman", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("pacman package ID", packageId))
            : RunSingleBrokerStepAsync(broker, BrokerActionId.PacmanRemovePackage, packageId.Trim(), null, $"pacman -R {packageId.Trim()}", $"Remove {packageId.Trim()} via pacman", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("pacman", ["-Q", "--", packageId.Trim()], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
