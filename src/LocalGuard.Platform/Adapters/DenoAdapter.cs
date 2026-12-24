using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class DenoAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"Found latest (stable )?version\s+v?(?<ver>[0-9]+\.[0-9]+\.[0-9]+[^\s]*)", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex DenoLatestRegex();

    private readonly Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> _deno;

    public DenoAdapter(ILocalGuardLogger logger) : this(logger, (arguments, timeoutMs, ct) => ProcessRunner.RunAsync("deno", arguments, timeoutMs, ct)) { }

    internal DenoAdapter(ILocalGuardLogger logger, Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> deno) : base(logger) => _deno = deno;

    public override string Id => "deno";
    public override string DisplayName => "Deno Runtime";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "deno";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await _deno(["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Deno", res) is { } failure) return FailedDiscovery(failure);
        var first = res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "";
        var parts = first.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
            result.Applications.Add(new InstalledApplication { Name = "Deno", PackageId = "deno", Version = parts[1], Source = Id });
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        var currentVer = installed.Applications.FirstOrDefault()?.Version ?? string.Empty;

        var res = await _deno(["upgrade", "--dry-run"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (installed.DiscoveryFailed) return FailedCheck(installed.Note ?? "Deno could not be started.");
        if (DescribeCheckFailure("Deno", res) is { } failure) return FailedCheck(failure);

        var combined = $"{res.StdOut}\n{res.StdErr}";
        var latest = ParseLatestVersion(combined);
        if (latest is null && !combined.Contains("most recent", StringComparison.OrdinalIgnoreCase)) return FailedCheck("Deno gave an answer that LocalGuard cannot read.");
        if (!string.IsNullOrWhiteSpace(latest) && PackageRegistryHttpClient.IsNewerVersion(currentVer, latest))
        {
            result.PendingUpdates.Add(new PendingUpdateItem
            {
                Name = "Deno",
                Id = "deno",
                CurrentVersion = currentVer,
                AvailableVersion = latest,
                Source = Id
            });
        }

        return result;
    }

    public static string? ParseLatestVersion(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        var match = DenoLatestRegex().Match(output);
        return match.Success ? match.Groups["ver"].Value.Trim() : null;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        RunProcessExecutionAsync("deno", ["upgrade"], "deno upgrade", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafeVersion(targetVersion)
            ? Task.FromResult(InvalidTargetResult("Deno version", targetVersion))
            : RunProcessExecutionAsync("deno", ["upgrade", "--version", targetVersion.Trim().TrimStart('v', 'V')], $"deno rollback {targetVersion.Trim()}", onOutputLine, ct);
}
