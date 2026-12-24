using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class AptAdapter : BasePackageAdapter
{
    public AptAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "apt";
    public override string DisplayName => "APT / dpkg";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "dpkg-query";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsLinux();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("dpkg-query", ["-W", "-f=${Package}\t${Version}\n"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Split('\t');
            if (parts.Length >= 2)
                result.Applications.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[1].Trim(), Source = Id });
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        if (!ProcessRunner.CommandExists("apt")) return result;
        var res = await ProcessRunner.RunAsync("apt", ["list", "--upgradable"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("apt", res) is { } failure) return FailedCheck(failure);

        result.PendingUpdates.AddRange(ParseAptUpgradable(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseAptUpgradable(string output)
    {
        var list = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = raw.Trim();
            if (trimmed.StartsWith("Listing", StringComparison.OrdinalIgnoreCase)) continue;
            var slash = trimmed.IndexOf('/');
            if (slash <= 0) continue;

            var pkg = trimmed[..slash].Trim();
            var parts = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var avail = parts.Length >= 2 ? parts[1] : "Available";
            var currentVer = "Installed";
            const string marker = "[upgradable from:";
            var markerIdx = trimmed.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (markerIdx >= 0)
            {
                var start = markerIdx + marker.Length;
                var end = trimmed.IndexOf(']', start);
                if (end > start)
                {
                    var extracted = trimmed[start..end].Trim();
                    if (!string.IsNullOrWhiteSpace(extracted)) currentVer = extracted;
                }
            }

            list.Add(new PendingUpdateItem
            {
                Name = pkg,
                Id = pkg,
                CurrentVersion = currentVer,
                AvailableVersion = avail,
                Source = "apt",
                RequiresElevation = true,
                SuggestedBrokerAction = BrokerActionId.AptUpgradePackage
            });
        }
        return list;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id))
        {
            return Task.FromResult(InvalidTargetResult("apt package ID", item.Id));
        }

        return RunSingleBrokerStepAsync(
            broker,
            BrokerActionId.AptUpgradePackage,
            item.Id.Trim(),
            null,
            $"apt-get install {item.Id.Trim()}",
            $"Upgrade apt package {item.Id.Trim()}",
            onOutputLine,
            ct);
    }

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("apt package ID", packageId))
            : RunSingleBrokerStepAsync(broker, BrokerActionId.AptRemovePackage, packageId.Trim(), null, $"Remove {packageId.Trim()}", $"apt-get remove {packageId.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("apt package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("apt version", targetVersion))
        : RunSingleBrokerStepAsync(broker, BrokerActionId.AptRollbackPackage, packageId.Trim(), targetVersion.Trim(), $"Downgrade {packageId.Trim()} to {targetVersion.Trim()}", $"apt-get install {packageId.Trim()}={targetVersion.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("dpkg", ["-s", "--", packageId.Trim()], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
