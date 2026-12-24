using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class CargoAdapter : BasePackageAdapter
{
    public CargoAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "cargo";
    public override string DisplayName => "Cargo Crates";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "cargo";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("cargo", ["install", "--list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Cargo", res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseCargoInstallList(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseCargoInstallList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (raw.StartsWith(' ')) continue;
            var line = raw.Trim();
            var idx = line.IndexOf(" v", StringComparison.Ordinal);
            if (idx > 0 && line.EndsWith(':'))
            {
                var name = line[..idx].Trim();
                var rawVer = line[(idx + 2)..^1].Trim();
                var version = rawVer.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
                list.Add(new InstalledApplication { Name = name, PackageId = name, Version = version, Source = "cargo", InstallLocation = rawVer.Contains('(') ? rawVer[(rawVer.IndexOf('(') + 1)..].TrimEnd(')') : null });
            }
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        return await CheckAgainstRegistryAsync(
            OnlyFromRegistry(installed, "Cargo crates"), "Cargo crates", "crates.io",
            id => PackageRegistryHttpClient.GetCratesIoLatestVersionAsync(id, Logger, ct),
            null, ct).ConfigureAwait(false);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id)) return Task.FromResult(InvalidTargetResult("Cargo crate ID", item.Id));
        var id = item.Id.Trim();
        if (ProcessRunner.CommandExists("cargo-install-update"))
        {
            return RunProcessExecutionAsync("cargo", ["install-update", id], $"cargo install-update {id}", onOutputLine, ct);
        }
        return RunProcessExecutionAsync("cargo", ["install", "--", id], $"cargo install {id}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Cargo crate ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Cargo version", targetVersion))
        : RunProcessExecutionAsync("cargo", ["install", "--version", targetVersion.Trim(), "--locked", "--", packageId.Trim()], $"cargo rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Cargo crate ID", packageId))
            : RunProcessExecutionAsync("cargo", ["uninstall", "--", packageId.Trim()], $"cargo uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("cargo", ["install", "--list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseCargoInstallList(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
