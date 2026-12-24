using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class PoetryAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"Poetry \(version\s+(?<ver>[^\)]+)\)", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex PoetryVerRegex();

    public PoetryAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "poetry";
    public override string DisplayName => "Python Poetry CLI";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "poetry";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("poetry", ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("Poetry", res) is { } failure) return FailedDiscovery(failure);
        var ver = ParsePoetryVersion(res.StdOut);
        if (!string.IsNullOrWhiteSpace(ver))
        {
            result.Applications.Add(new InstalledApplication { Name = "Poetry", PackageId = "poetry", Version = ver, Source = Id });
        }
        return result;
    }

    public static string? ParsePoetryVersion(string output)
    {
        var m = PoetryVerRegex().Match(output);
        if (m.Success) return m.Groups["ver"].Value.Trim();
        return null;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        return await CheckAgainstRegistryAsync(
            installed, "Poetry installs", "PyPI",
            id => PackageRegistryHttpClient.GetPyPiLatestVersionAsync(id, Logger, ct),
            null, ct).ConfigureAwait(false);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        RunProcessExecutionAsync("poetry", ["self", "update"], "poetry self update", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var res = await ProcessRunner.RunAsync("poetry", ["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
