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
        var res = await ProcessRunner.RunAsync("cargo", ["install", "--list"], 15000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0) return result;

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
                list.Add(new InstalledApplication { Name = name, PackageId = name, Version = version, Source = "cargo" });
            }
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (installed.Applications.Count == 0) return result;

        if (installed.Applications.Count > 25)
        {
            result.Note = $"Checked first 25 of {installed.Applications.Count} Cargo crates against crates.io.";
        }

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();
        var tasks = installed.Applications.Take(25).Select(async app =>
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) return;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient.GetCratesIoLatestVersionAsync(app.PackageId, Logger, ct).ConfigureAwait(false);
                if (latest is not null && PackageRegistryHttpClient.IsNewerVersion(app.Version, latest))
                {
                    pending.Add(new PendingUpdateItem
                    {
                        Name = app.Name,
                        Id = app.PackageId,
                        CurrentVersion = app.Version,
                        AvailableVersion = latest,
                        Source = Id
                    });
                }
            }
            finally
            {
                gate.Release();
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);
        result.PendingUpdates.AddRange(pending.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase));
        return result;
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
            return RunProcessExecutionAsync("cargo", ["install-update", id], $"cargo install-update {id}", onOutputLine, ct, timeoutMs: 600_000);
        }
        return RunProcessExecutionAsync("cargo", ["install", "--", id], $"cargo install {id}", onOutputLine, ct, timeoutMs: 600_000);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Cargo crate ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Cargo version", targetVersion))
        : RunProcessExecutionAsync("cargo", ["install", "--version", targetVersion.Trim(), "--locked", "--", packageId.Trim()], $"cargo rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct, timeoutMs: 600_000);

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
        var res = await ProcessRunner.RunAsync("cargo", ["install", "--list"], 10000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseCargoInstallList(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
