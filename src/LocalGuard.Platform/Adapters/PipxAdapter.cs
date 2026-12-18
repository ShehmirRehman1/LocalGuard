using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class PipxAdapter : BasePackageAdapter
{
    public PipxAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "pipx";
    public override string DisplayName => "pipx Python Apps";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "pipx";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("pipx", ["list", "--json"], 20000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.Applications = ParsePipxListJson(res.StdOut, Logger);
        return result;
    }

    public static List<InstalledApplication> ParsePipxListJson(string json, ILocalGuardLogger? logger = null)
    {
        var list = new List<InstalledApplication>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("venvs", out var venvs) &&
                venvs.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in venvs.EnumerateObject())
                {
                    var version = string.Empty;
                    if (prop.Value.ValueKind == JsonValueKind.Object &&
                        prop.Value.TryGetProperty("metadata", out var meta) &&
                        meta.ValueKind == JsonValueKind.Object &&
                        meta.TryGetProperty("main_package", out var mainPkg) &&
                        mainPkg.ValueKind == JsonValueKind.Object)
                    {
                        version = TryGetJsonString(mainPkg, "package_version") ?? string.Empty;
                    }
                    list.Add(new InstalledApplication { Name = prop.Name, PackageId = prop.Name, Version = version, Source = "pipx" });
                }
            }
        }
        catch (Exception ex)
        {
            logger?.Warn("pipx", "Failed parsing pipx JSON", ex);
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
            result.Note = $"Checked first 25 of {installed.Applications.Count} pipx apps against PyPI.";
        }

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();
        var tasks = installed.Applications.Take(25).Select(async app =>
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) return;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient.GetPyPiLatestVersionAsync(app.PackageId, Logger, ct).ConfigureAwait(false);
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
            ? Task.FromResult(InvalidTargetResult("pipx package ID", item.Id))
            : RunProcessExecutionAsync("pipx", ["upgrade", item.Id.Trim()], $"pipx upgrade {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("pipx package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("pipx version", targetVersion))
        : RunProcessExecutionAsync("pipx", ["install", $"{packageId.Trim()}=={targetVersion.Trim()}", "--force"], $"pipx rollback {packageId.Trim()}=={targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("pipx package ID", packageId))
            : RunProcessExecutionAsync("pipx", ["uninstall", packageId.Trim()], $"pipx uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("pipx", ["list", "--short"], 10000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0) return false;
        var target = packageId.Trim();
        return res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault())
            .Any(name => string.Equals(name, target, StringComparison.OrdinalIgnoreCase));
    }
}
