using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class PnpmAdapter : BasePackageAdapter
{
    public PnpmAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "pnpm";
    public override string DisplayName => "pnpm Global Packages";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => OperatingSystem.IsWindows() ? "pnpm.cmd" : "pnpm";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["list", "-g", "--depth=0", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut))
        {
            // pnpm answers with this error until it is set up for tools that work everywhere, so there is nothing to list
            if ($"{res.StdOut}{res.StdErr}".Contains("ERR_PNPM_NO_GLOBAL_BIN_DIR", StringComparison.Ordinal)) return result;
            return FailedDiscovery($"pnpm gave no list ({ProcessRunner.Describe(res)}).");
        }

        if (DescribeJsonCheckFailure("pnpm", res) is { } failure) return FailedDiscovery(failure);
        result.Applications = ParseNpmOrPnpmJson(res.StdOut, Id);
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["outdated", "-g", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // pnpm exits 1 when outdated packages exist
        if (DescribeJsonCheckFailure("pnpm", res, 0, 1) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut))
        {
            return res.ExitCode == 0 ? result : FailedCheck("pnpm reported an error (exit code 1).");
        }

        result.PendingUpdates.AddRange(ParseNodeOutdated(res.StdOut, Id, runningLocks));
        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id)) return Task.FromResult(InvalidTargetResult("pnpm package ID", item.Id));
        var ver = IsSafeVersion(item.AvailableVersion) ? item.AvailableVersion.Trim() : "latest";
        return RunProcessExecutionAsync(CliCommandName, ["add", "-g", "--", $"{item.Id.Trim()}@{ver}"], $"pnpm add -g {item.Id.Trim()}@{ver}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return Task.FromResult(InvalidTargetResult("pnpm package ID", packageId));
        if (!IsSafeVersion(targetVersion)) return Task.FromResult(InvalidTargetResult("pnpm version", targetVersion));
        return RunProcessExecutionAsync(CliCommandName, ["add", "-g", "--", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"pnpm rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("pnpm package ID", packageId))
            : RunProcessExecutionAsync(CliCommandName, ["remove", "-g", "--", packageId.Trim()], $"pnpm remove -g {packageId.Trim()}", onOutputLine, ct);
}
