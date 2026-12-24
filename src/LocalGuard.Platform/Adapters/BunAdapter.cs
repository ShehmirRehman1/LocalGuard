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
        var res = await ProcessRunner.RunAsync("bun", ["pm", "ls", "-g"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (res is { Started: true, TimedOut: false } && HasNothingYet($"{res.StdOut}{res.StdErr}")) return result;
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseBunPmList(res.StdOut);
        return result;
    }

    /// <summary>Bun ends with an error when no package was ever installed for the whole account.</summary>
    internal static bool HasNothingYet(string answer) =>
        answer.Contains("No package.json was found", StringComparison.OrdinalIgnoreCase) || answer.Contains("Lockfile not found", StringComparison.OrdinalIgnoreCase);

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
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        return await CheckAgainstRegistryAsync(
            installed, "Bun global packages", "npm registry",
            id => PackageRegistryHttpClient.GetNpmLatestVersionAsync(id, Logger, ct),
            item => ApplyAiLockCheck(item, runningLocks), ct).ConfigureAwait(false);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Bun package ID", item.Id))
            : RunProcessExecutionAsync("bun", ["add", "-g", $"{item.Id.Trim()}@{(IsSafeVersion(item.AvailableVersion) ? item.AvailableVersion.Trim() : "latest")}"], $"bun add -g {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("Bun package ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("Bun version", targetVersion))
        : RunProcessExecutionAsync("bun", ["add", "-g", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"bun rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Bun package ID", packageId))
            : RunProcessExecutionAsync("bun", ["remove", "-g", packageId.Trim()], $"bun remove -g {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var cli = ResolveSmokeBinary(packageId);
        if (cli is null) return (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications.Exists(a => packageId.Trim().Equals(a.PackageId, StringComparison.OrdinalIgnoreCase));
        if (!ProcessRunner.CommandExists(cli)) return false;
        var res = await ProcessRunner.RunAsync(cli, ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
