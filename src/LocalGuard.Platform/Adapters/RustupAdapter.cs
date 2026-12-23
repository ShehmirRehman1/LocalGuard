using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class RustupAdapter : BasePackageAdapter
{
    public RustupAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "rustup";
    public override string DisplayName => "Rustup Toolchains";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "rustup";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("rustup", ["toolchain", "list"], 10000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            var tc = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(tc))
            {
                result.Applications.Add(new InstalledApplication
                {
                    Name = $"Rust ({tc})",
                    PackageId = tc,
                    Version = line.Contains("default") ? "default" : "installed",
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
        var res = await ProcessRunner.RunAsync("rustup", ["check"], 15000, ct).ConfigureAwait(false);
        // Newer rustup versions exit 100 when updates are available
        if (DescribeCheckFailure("rustup", res, 0, 100) is { } failure) return FailedCheck(failure);

        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!raw.Contains("Update available", StringComparison.OrdinalIgnoreCase)) continue;
            var colon = raw.IndexOf(':');
            if (colon > 0)
            {
                var tc = raw[..colon].Trim();
                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = $"Rust ({tc})",
                    Id = tc,
                    CurrentVersion = "Installed",
                    AvailableVersion = "Update available",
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
            ? Task.FromResult(InvalidTargetResult("rustup toolchain ID", item.Id))
            : RunProcessExecutionAsync("rustup", ["update", item.Id.Trim()], $"rustup update {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafeVersion(targetVersion)
            ? Task.FromResult(InvalidTargetResult("rustup toolchain target", targetVersion))
            : RunProcessExecutionAsync("rustup", ["default", targetVersion.Trim()], $"rustup default {targetVersion.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("rustc", ["--version"], 8000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
