using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class BunAdapter : BasePackageAdapter
{
    public BunAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "bun";
    public override string DisplayName => "Bun Global Packages";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "bun";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("bun", ["pm", "ls", "-g"], 15000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0) return result;

        result.Applications = ParseBunPmList(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseBunPmList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim().TrimStart('├', '└', '─', '│', ' ');
            if (string.IsNullOrWhiteSpace(line) ||
                line.StartsWith('/') ||
                line.Contains(@":\", StringComparison.Ordinal) ||
                line.Contains("node_modules", StringComparison.OrdinalIgnoreCase) ||
                line.EndsWith(':'))
            {
                continue;
            }

            var atIdx = line.LastIndexOf('@');
            if (atIdx > 0)
            {
                var name = line[..atIdx].Trim();
                var ver = line[(atIdx + 1)..].Trim();
                if (!string.IsNullOrWhiteSpace(name) && !name.Any(char.IsWhiteSpace))
                    list.Add(new InstalledApplication { Name = name, PackageId = name, Version = ver, Source = "bun" });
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
            result.Note = $"Checked first 25 of {installed.Applications.Count} Bun global packages against npm registry.";
        }

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();
        var tasks = installed.Applications.Take(25).Select(async app =>
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) return;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient.GetNpmLatestVersionAsync(app.PackageId, Logger, ct).ConfigureAwait(false);
                if (latest is not null && PackageRegistryHttpClient.IsNewerVersion(app.Version, latest))
                {
                    var item = new PendingUpdateItem
                    {
                        Name = app.Name,
                        Id = app.PackageId,
                        CurrentVersion = app.Version,
                        AvailableVersion = latest,
                        Source = Id
                    };
                    ApplyAiLockCheck(item, runningLocks);
                    pending.Add(item);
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
            ? Task.FromResult(InvalidTargetResult("Bun package ID", item.Id))
            : RunProcessExecutionAsync("bun", ["update", "-g", "--", item.Id.Trim()], $"bun update -g {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Bun package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Bun version", targetVersion))
        : RunProcessExecutionAsync("bun", ["add", "-g", "--", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"bun rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Bun package ID", packageId))
            : RunProcessExecutionAsync("bun", ["remove", "-g", "--", packageId.Trim()], $"bun remove -g {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var cli = ResolveSmokeBinary(packageId) ?? "bun";
        if (!ProcessRunner.CommandExists(cli)) return true;
        var res = await ProcessRunner.RunAsync(cli, ["--version"], 8000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
