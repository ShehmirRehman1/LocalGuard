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
        var res = await ProcessRunner.RunAsync("dotnet", ["tool", "list", "-g"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (res.TimedOut) return FailedDiscovery(DescribeCheckFailure(".NET", res)!);
        if ($"{res.StdOut}{res.StdErr}".Contains("No .NET SDKs were found", StringComparison.OrdinalIgnoreCase)) return result; // tools need the SDK
        if (DescribeCheckFailure(".NET", res) is { } failure) return FailedDiscovery(failure);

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
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        return await CheckAgainstRegistryAsync(
            installed, ".NET global tools", "NuGet",
            id => PackageRegistryHttpClient.GetNuGetLatestStableVersionAsync(id, Logger, ct),
            null, ct).ConfigureAwait(false);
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
        : RunProcessExecutionAsync("dotnet", GoBackArguments(packageId.Trim(), targetVersion.Trim()), $"dotnet tool rollback {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    internal static string[] GoBackArguments(string id, string version) => ["tool", "update", "-g", id, "--version", version, "--allow-downgrade"];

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
        var res = await ProcessRunner.RunAsync("dotnet", ["tool", "list", "-g"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseToolListOutput(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
