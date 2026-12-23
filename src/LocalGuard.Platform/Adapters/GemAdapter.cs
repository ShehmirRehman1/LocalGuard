using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class GemAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^(?<name>[^\s\(]+)\s+\((?<ver>[^\)]+)\)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex GemListRegex();

    [GeneratedRegex(@"^(?<name>[^\s\(]+)\s+\((?<curr>[^\s,\)]+)(?:,\s*[^<]+)?\s+<\s+(?<avail>[^\s\)]+)\)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex GemOutdatedRegex();

    public GemAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "gem";
    public override string DisplayName => "RubyGems";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => OperatingSystem.IsWindows() ? "gem.cmd" : "gem";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["list", "--local"], 15000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseGemList(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseGemList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var m = GemListRegex().Match(raw.Trim());
            if (m.Success)
            {
                var name = m.Groups["name"].Value.Trim();
                var ver = m.Groups["ver"].Value.Split(',')[0].Replace("default:", "", StringComparison.OrdinalIgnoreCase).Trim();
                list.Add(new InstalledApplication { Name = name, PackageId = name, Version = ver, Source = "gem" });
            }
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["outdated"], 20000, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("RubyGems", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseGemOutdated(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseGemOutdated(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var m = GemOutdatedRegex().Match(raw.Trim());
            if (m.Success)
            {
                var name = m.Groups["name"].Value.Trim();
                items.Add(new PendingUpdateItem
                {
                    Name = name,
                    Id = name,
                    CurrentVersion = m.Groups["curr"].Value.Trim(),
                    AvailableVersion = m.Groups["avail"].Value.Trim(),
                    Source = "gem"
                });
            }
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("RubyGem ID", item.Id))
            : RunProcessExecutionAsync(CliCommandName, ["update", "--", item.Id.Trim()], $"gem update {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("RubyGem ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("RubyGem version", targetVersion))
        : RunProcessExecutionAsync(CliCommandName, ["install", packageId.Trim(), "-v", targetVersion.Trim()], $"gem install {packageId.Trim()} -v {targetVersion.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("RubyGem ID", packageId))
            : RunProcessExecutionAsync(CliCommandName, ["uninstall", "-aIx", "--", packageId.Trim()], $"gem uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync(CliCommandName, ["list", "--local"], 8000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseGemList(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
