using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class DotnetToolAdapter : BasePackageAdapter
{
    public DotnetToolAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "dotnet-tool";
    public override string DisplayName => ".NET Global Tools";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "dotnet";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("dotnet", ["tool", "list", "-g"], 15000, ct).ConfigureAwait(false);
        // Guard against runtime-only installations (no SDK) returning prose errors
        if (!res.Started || res.ExitCode != 0 || !res.StdOut.Contains("Package Id", StringComparison.OrdinalIgnoreCase))
        {
            result.Note = "dotnet global tool discovery skipped (.NET SDK or global tools unavailable).";
            return result;
        }

        result.Applications = ParseToolListOutput(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseToolListOutput(string output)
    {
        var list = new List<InstalledApplication>();
        var pastHeader = false;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("---", StringComparison.Ordinal)) { pastHeader = true; continue; }
            if (!pastHeader) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
                list.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[1], Source = "dotnet-tool" });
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
            result.Note = $"Checked first 25 of {installed.Applications.Count} .NET global tools against NuGet.";
        }

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();
        var tasks = installed.Applications.Take(25).Select(async app =>
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) return;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient.GetNuGetLatestStableVersionAsync(app.PackageId, Logger, ct).ConfigureAwait(false);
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
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult(".NET tool ID", item.Id))
            : RunProcessExecutionAsync("dotnet", ["tool", "update", "-g", item.Id.Trim()], $"dotnet tool update -g {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult(".NET tool ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult(".NET tool version", targetVersion))
        : RunProcessExecutionAsync("dotnet", ["tool", "update", "-g", packageId.Trim(), "--version", targetVersion.Trim()], $"dotnet tool rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult(".NET tool ID", packageId))
            : RunProcessExecutionAsync("dotnet", ["tool", "uninstall", "-g", packageId.Trim()], $"dotnet tool uninstall -g {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("dotnet", ["tool", "list", "-g"], 10000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseToolListOutput(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
