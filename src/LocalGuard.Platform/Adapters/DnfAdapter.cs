using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class DnfAdapter : BasePackageAdapter
{
    public DnfAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "dnf";
    public override string DisplayName => "DNF / RPM";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    protected override string CliCommandName => "dnf";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsLinux();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("rpm", ["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Split('\t');
            if (parts.Length >= 2)
                result.Applications.Add(new InstalledApplication { Name = parts[0].Trim(), PackageId = parts[0].Trim(), Version = parts[1].Trim(), Source = Id });
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("dnf", ["check-update", "-q"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        // dnf exits 100 when updates are available
        if (DescribeCheckFailure("dnf", res, 0, 100) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseCheckUpdate(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseCheckUpdate(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (line.StartsWith("Obsoleting", StringComparison.OrdinalIgnoreCase)) break;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                var lastDot = parts[0].LastIndexOf('.');
                if (lastDot <= 0) continue;
                var pkg = parts[0][..lastDot];
                items.Add(new PendingUpdateItem
                {
                    Name = pkg,
                    Id = pkg,
                    CurrentVersion = "Installed",
                    AvailableVersion = parts[1],
                    Source = "dnf",
                    RequiresElevation = true,
                    SuggestedBrokerAction = BrokerActionId.DnfUpgradePackage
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
            ? Task.FromResult(InvalidTargetResult("dnf package ID", item.Id))
            : RunSingleBrokerStepAsync(broker, BrokerActionId.DnfUpgradePackage, item.Id.Trim(), null, $"dnf upgrade {item.Id.Trim()}", $"Upgrade {item.Id.Trim()} via dnf", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("dnf package ID", packageId))
            : RunSingleBrokerStepAsync(broker, BrokerActionId.DnfRemovePackage, packageId.Trim(), null, $"dnf remove {packageId.Trim()}", $"Remove {packageId.Trim()} via dnf", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("dnf package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("dnf version", targetVersion))
        : RunSingleBrokerStepAsync(broker, BrokerActionId.DnfRollbackPackage, packageId.Trim(), targetVersion.Trim(), $"dnf downgrade {packageId.Trim()}-{targetVersion.Trim()}", $"Downgrade {packageId.Trim()} via dnf", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("rpm", ["-q", "--", packageId.Trim()], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
