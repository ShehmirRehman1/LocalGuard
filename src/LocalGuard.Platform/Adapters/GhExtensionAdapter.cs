using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class GhExtensionAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"\[(?<name>[^\]]+)\]:\s*would have upgraded from\s+(?<curr>\S+)\s+to\s+(?<avail>\S+)", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex GhDryRunRegex();

    public GhExtensionAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "gh-ext";
    public override string DisplayName => "GitHub CLI Extensions";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "gh";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("gh", ["extension", "list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if ($"{res.StdOut}{res.StdErr}".Contains("no installed extensions", StringComparison.OrdinalIgnoreCase)) return result;
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);

        result.Applications = ParseExtensionList(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseExtensionList(string output)
    {
        var list = new List<InstalledApplication>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var cols = raw.Split('\t', StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length >= 2)
            {
                list.Add(new InstalledApplication
                {
                    Name = cols[0].Trim(),
                    PackageId = cols[1].Trim(),
                    Version = cols.Length >= 3 ? cols[2].Trim() : string.Empty,
                    Source = "gh-ext"
                });
            }
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("gh", ["extension", "upgrade", "--all", "--dry-run"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if ($"{res.StdOut}{res.StdErr}".Contains("no installed extensions", StringComparison.OrdinalIgnoreCase)) return result;
        if (DescribeCheckFailure("GitHub CLI", res) is { } failure) return FailedCheck(failure);

        result.PendingUpdates.AddRange(ParseDryRunOutput($"{res.StdOut}\n{res.StdErr}"));
        if (result.PendingUpdates.Count > 0) UseRepositoryNames(result.PendingUpdates, (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications);
        return result;
    }

    /// <summary>The list of updates says "dash", the list of extensions "dlvhdr/gh-dash". Only the long name finds the extension again after the update.</summary>
    internal static void UseRepositoryNames(IEnumerable<PendingUpdateItem> updates, IReadOnlyList<InstalledApplication> installed)
    {
        foreach (var update in updates)
        {
            if (installed.Where(a => a.PackageId?.EndsWith($"/gh-{update.Id}", StringComparison.OrdinalIgnoreCase) == true).ToList() is [{ PackageId: { } repository }]) update.Id = repository;
        }
    }

    public static List<PendingUpdateItem> ParseDryRunOutput(string output)
    {
        var items = new List<PendingUpdateItem>();
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var match = GhDryRunRegex().Match(raw);
            if (match.Success)
            {
                var name = match.Groups["name"].Value.Trim();
                var curr = match.Groups["curr"].Value.Trim();
                var avail = match.Groups["avail"].Value.Trim();
                items.Add(new PendingUpdateItem
                {
                    Name = name,
                    Id = name,
                    CurrentVersion = curr,
                    AvailableVersion = avail,
                    Source = "gh-ext"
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
            ? Task.FromResult(InvalidTargetResult("GitHub extension ID", item.Id))
            : RunProcessExecutionAsync("gh", ["extension", "upgrade", "--", item.Id.Trim()], $"gh extension upgrade {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("GitHub extension ID", packageId))
            : RunProcessExecutionAsync("gh", ["extension", "remove", "--", packageId.Trim()], $"gh extension remove {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("gh", ["extension", "list"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0) return false;
        var target = packageId.Trim();
        return ParseExtensionList(res.StdOut).Any(a =>
            a.Name.Equals(target, StringComparison.OrdinalIgnoreCase) ||
            (a.PackageId?.Equals(target, StringComparison.OrdinalIgnoreCase) ?? false));
    }
}
