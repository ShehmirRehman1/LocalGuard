using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class ScoopAdapter : BasePackageAdapter
{
    public ScoopAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "Scoop";
    public override string DisplayName => "Scoop";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "scoop";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("scoop", ["list"], 20000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        var pastHeader = false;
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("---", StringComparison.Ordinal)) { pastHeader = true; continue; }
            if (!pastHeader || string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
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
        var res = await ProcessRunner.RunAsync("scoop", ["status"], 20000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Scoop", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        var pastHeader = false;
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("---", StringComparison.Ordinal)) { pastHeader = true; continue; }
            if (!pastHeader || string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 3)
            {
                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = parts[0],
                    Id = parts[0],
                    CurrentVersion = parts[1],
                    AvailableVersion = parts[2],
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
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", item.Id))
            : RunProcessExecutionAsync("scoop", ["update", item.Id.Trim()], $"Scoop update {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Scoop version", targetVersion))
        : RunProcessExecutionAsync("scoop", ["reset", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"Scoop reset {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Scoop package ID", packageId))
            : RunProcessExecutionAsync("scoop", ["uninstall", packageId.Trim()], $"Scoop uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var id = packageId.Trim();
        var cli = ResolveSmokeBinary(id);
        if (cli is not null)
        {
            if (!ProcessRunner.CommandExists(cli)) return false;
            var r = await ProcessRunner.RunAsync(cli, ["--version"], 8000, ct).ConfigureAwait(false);
            return r.Started && r.ExitCode == 0;
        }
        var res = await ProcessRunner.RunAsync("scoop", ["list", id], 10000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
