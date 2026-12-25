using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class VsCodeExtensionAdapter : BasePackageAdapter
{
    public VsCodeExtensionAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "VSCode";
    public override string DisplayName => "VS Code Extensions";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => OperatingSystem.IsWindows() ? "code.cmd" : "code";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["--list-extensions", "--show-versions"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("VS Code", res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseExtensionList(res.StdOut);
        VsCodeExtensionNames.AddTo(result.Applications);
        return result;
    }

    public static List<InstalledApplication> ParseExtensionList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = raw.Trim();
            var at = trimmed.LastIndexOf('@');
            if (at > 0)
            {
                var id = trimmed[..at];
                var ver = trimmed[(at + 1)..];
                list.Add(new InstalledApplication { Name = id, PackageId = id, Version = ver, Source = "VSCode" });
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
        if (installed.DiscoveryFailed) return FailedCheck(installed.Note ?? "VS Code extensions could not be listed.");
        if (installed.Applications.Count == 0) return result;

        var ids = installed.Applications
            .Select(a => a.PackageId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var latestById = await PackageRegistryHttpClient
            .GetVsCodeExtensionLatestVersionsAsync(ids, Logger, ct)
            .ConfigureAwait(false);
        if (latestById.Count == 0) return FailedCheck("The VS Code Marketplace did not answer.");
        var missing = ids.Count(id => !latestById.ContainsKey(id));
        if (missing > 0)
        {
            result.Note = $"{missing} of {ids.Count} VS Code extensions could not be looked up on the Marketplace.";
            RunContext.Current?.Check?.Partly(result.Note);
        }

        foreach (var app in installed.Applications)
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) continue;
            if (latestById.TryGetValue(app.PackageId, out var latest) &&
                PackageRegistryHttpClient.IsNewerVersion(app.Version, latest))
            {
                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = app.Name,
                    FriendlyName = app.FriendlyName,
                    Id = app.PackageId,
                    CurrentVersion = app.Version,
                    AvailableVersion = latest,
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
            ? Task.FromResult(InvalidTargetResult("VS Code extension ID", item.Id))
            : RunProcessExecutionAsync(CliCommandName, ["--install-extension", item.Id.Trim(), "--force"], $"code --install-extension {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("VS Code extension ID", packageId))
            : RunProcessExecutionAsync(CliCommandName, ["--uninstall-extension", packageId.Trim()], $"code --uninstall-extension {packageId.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("VS Code extension ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("VS Code extension version", targetVersion))
        : RunProcessExecutionAsync(CliCommandName, ["--install-extension", $"{packageId.Trim()}@{targetVersion.Trim()}", "--force"], $"code rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync(CliCommandName, ["--list-extensions", "--show-versions"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseExtensionList(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
