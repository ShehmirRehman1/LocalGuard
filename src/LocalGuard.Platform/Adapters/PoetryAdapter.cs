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
        var res = await ProcessRunner.RunAsync("poetry", ["--version"], 8000, ct).ConfigureAwait(false);
        if (res.Started && res.ExitCode == 0)
        {
            var ver = ParsePoetryVersion(res.StdOut);
            if (!string.IsNullOrWhiteSpace(ver))
            {
                result.Applications.Add(new InstalledApplication { Name = "Poetry", PackageId = "poetry", Version = ver, Source = Id });
            }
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
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        var curr = installed.Applications.FirstOrDefault()?.Version;
        if (string.IsNullOrWhiteSpace(curr)) return result;

        var latest = await PackageRegistryHttpClient.GetPyPiLatestVersionAsync("poetry", Logger, ct).ConfigureAwait(false);
        if (latest is not null && PackageRegistryHttpClient.IsNewerVersion(curr, latest))
        {
            result.PendingUpdates.Add(new PendingUpdateItem
            {
                Name = "Poetry",
                Id = "poetry",
                CurrentVersion = curr,
                AvailableVersion = latest,
                Source = Id
            });
        }
        return result;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        RunProcessExecutionAsync("poetry", ["self", "update"], "poetry self update", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var res = await ProcessRunner.RunAsync("poetry", ["--version"], 8000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
