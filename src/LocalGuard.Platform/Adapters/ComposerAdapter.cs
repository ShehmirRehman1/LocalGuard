using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class ComposerAdapter : BasePackageAdapter
{
    public ComposerAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "composer";
    public override string DisplayName => "PHP Composer Global Packages";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "composer";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["global", "show", "--format=json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.Applications = ParseComposerShowJson(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseComposerShowJson(string json)
    {
        var list = new List<InstalledApplication>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("installed", out var arr) ||
                arr.ValueKind != JsonValueKind.Array)
                return list;
            foreach (var el in arr.EnumerateArray())
            {
                var name = TryGetJsonString(el, "name");
                var ver = TryGetJsonString(el, "version") ?? "";
                if (!string.IsNullOrWhiteSpace(name))
                    list.Add(new InstalledApplication { Name = name, PackageId = name, Version = ver.TrimStart('v'), Source = "composer" });
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Composer", "The answer could not be read", ex);
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync(CliCommandName, ["global", "outdated", "--direct", "--format=json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure("Composer", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseComposerOutdatedJson(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseComposerOutdatedJson(string json)
    {
        var items = new List<PendingUpdateItem>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                !doc.RootElement.TryGetProperty("installed", out var arr) ||
                arr.ValueKind != JsonValueKind.Array)
                return items;
            foreach (var el in arr.EnumerateArray())
            {
                var name = TryGetJsonString(el, "name");
                var curr = TryGetJsonString(el, "version") ?? "";
                var latest = TryGetJsonString(el, "latest") ?? "";
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(latest)) continue;
                items.Add(new PendingUpdateItem
                {
                    Name = name,
                    Id = name,
                    CurrentVersion = curr.TrimStart('v'),
                    AvailableVersion = latest.TrimStart('v'),
                    Source = "composer"
                });
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Composer", "The answer could not be read", ex);
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id)) return Task.FromResult(InvalidTargetResult("Composer package ID", item.Id));
        return RunProcessExecutionAsync(CliCommandName, UpdateArguments(item), $"composer global update {item.Id.Trim()}", onOutputLine, ct);
    }

    /// <summary>Without a version Composer takes the newest one that fits and writes its own "^" rule. A "^" from here is refused by Windows batch files.</summary>
    internal static string[] UpdateArguments(PendingUpdateItem item) => ["global", "require", "--", item.Id.Trim()];

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Composer package ID", packageId))
            : RunProcessExecutionAsync(CliCommandName, ["global", "remove", "--", packageId.Trim()], $"composer global remove {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync(CliCommandName, ["global", "show", "--format=json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0 &&
               ParseComposerShowJson(res.StdOut).Any(a => a.PackageId?.Equals(packageId.Trim(), StringComparison.OrdinalIgnoreCase) == true);
    }
}
