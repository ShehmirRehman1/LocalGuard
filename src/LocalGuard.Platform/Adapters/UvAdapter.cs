using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class UvAdapter : BasePackageAdapter
{
    private readonly Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> _uv;

    public UvAdapter(ILocalGuardLogger logger) : this(logger, (arguments, timeoutMs, ct) => ProcessRunner.RunAsync("uv", arguments, timeoutMs, ct)) { }

    internal UvAdapter(ILocalGuardLogger logger, Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> uv) : base(logger) => _uv = uv;

    public override string Id => "uv";
    public override string DisplayName => "uv Python Tools";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "uv";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await _uv(["tool", "list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("uv", res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseUvToolList(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseUvToolList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith('-') || string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && parts[1].StartsWith('v'))
            {
                list.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[1].TrimStart('v'), Source = "uv" });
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
            installed, "uv tools", "PyPI",
            id => PackageRegistryHttpClient.GetPyPiLatestVersionAsync(id, Logger, ct),
            null, ct).ConfigureAwait(false);
    }

    private async Task<AdapterExecutionResult> ChangeAsync(string[] arguments, Action<string>? onOutputLine, CancellationToken ct) =>
        ToExecutionResult(await _uv(arguments, ChangeTimeoutMs, ct).ConfigureAwait(false), $"uv {string.Join(' ', arguments)}", onOutputLine);

    /// <summary>uv holds a tool at the version it was installed with by number, as after going back. Its "upgrade" then does nothing and still ends with code 0.</summary>
    private async Task<AdapterExecutionResult> UpgradeAsync(string id, string oldVersion, Action<string>? onOutputLine, CancellationToken ct)
    {
        var result = await ChangeAsync(["tool", "upgrade", id], onOutputLine, ct).ConfigureAwait(false);
        if (!result.Succeeded) return result;

        var tools = await _uv(["tool", "list", "--show-version-specifiers", "--show-with"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        var line = Array.Find(tools.StdOut.Split('\n', StringSplitOptions.TrimEntries), l => l.StartsWith($"{id} v{oldVersion} ", StringComparison.OrdinalIgnoreCase));
        if (line?.Contains("[required:", StringComparison.Ordinal) != true) return result;
        if (!line.Contains("[with:", StringComparison.Ordinal)) return await ChangeAsync(["tool", "install", $"{id}@latest"], onOutputLine, ct).ConfigureAwait(false);

        result.Succeeded = false;
        result.Summary = $"uv holds {id} at version {oldVersion}. It was installed together with extra packages, which a new installation would lose. Install it again yourself with 'uv tool install {id}@latest --with ...'.";
        Logger.Warn(Id, result.Summary);
        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("uv tool ID", item.Id))
            : UpgradeAsync(item.Id.Trim(), item.CurrentVersion, onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("uv tool ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("uv version", targetVersion))
        : ChangeAsync(["tool", "install", $"{packageId.Trim()}=={targetVersion.Trim()}", "--force"], onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("uv tool ID", packageId))
            : ChangeAsync(["tool", "uninstall", packageId.Trim()], onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await _uv(["tool", "list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseUvToolList(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
