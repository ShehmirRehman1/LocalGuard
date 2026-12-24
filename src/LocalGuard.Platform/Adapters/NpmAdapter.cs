using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class NpmAdapter : BasePackageAdapter
{
    public NpmAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "npm";
    public override string DisplayName => "npm Global Packages";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => OperatingSystem.IsWindows() ? "npm.cmd" : "npm";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["ls", "-g", "--depth=0", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // npm exits 1 when some package has a problem, and still lists all of them
        if (DescribeJsonCheckFailure("npm", res, 0, 1) is not null || string.IsNullOrWhiteSpace(res.StdOut))
        {
            return FailedDiscovery($"npm gave no list ({ProcessRunner.Describe(res)}).");
        }
        result.Applications = ParseNpmOrPnpmJson(res.StdOut, Id);
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["outdated", "-g", "--depth=0", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // npm exits 1 when outdated packages exist
        if (DescribeJsonCheckFailure("npm", res, 0, 1) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut))
        {
            return res.ExitCode == 0 ? result : FailedCheck("npm reported an error (exit code 1).");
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
        if (!IsSafePackageId(item.Id)) return Task.FromResult(InvalidTargetResult("npm package ID", item.Id));
        var ver = IsSafeVersion(item.AvailableVersion) ? item.AvailableVersion.Trim() : "latest";
        return RunProcessExecutionAsync(CliCommandName, ["install", "-g", "--", $"{item.Id.Trim()}@{ver}"], $"npm install -g {item.Id.Trim()}@{ver}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("npm package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("npm version", targetVersion))
        : RunProcessExecutionAsync(CliCommandName, ["install", "-g", "--", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"npm rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("npm package ID", packageId))
            : RunProcessExecutionAsync(CliCommandName, ["uninstall", "-g", "--", packageId.Trim()], $"npm uninstall -g {packageId.Trim()}", onOutputLine, ct);
}
