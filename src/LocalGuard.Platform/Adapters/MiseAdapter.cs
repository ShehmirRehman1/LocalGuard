using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class MiseAdapter : BasePackageAdapter
{
    public MiseAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "mise";
    public override string DisplayName => "mise Runtime Manager";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "mise";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("mise", ["ls", "--json"], 15000, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.Applications = ParseMiseListJson(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParseMiseListJson(string json)
    {
        var list = new List<InstalledApplication>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return list;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (prop.Value.ValueKind != JsonValueKind.Array) continue;
                JsonElement? selected = null;
                foreach (var entry in prop.Value.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.Object) continue;
                    selected ??= entry;
                    if (entry.TryGetProperty("active", out var aEl) && aEl.ValueKind == JsonValueKind.True)
                    {
                        selected = entry;
                        break;
                    }
                }

                if (selected is null) continue;
                var ver = TryGetJsonString(selected.Value, "version") ?? "";
                list.Add(new InstalledApplication
                {
                    Name = prop.Name,
                    PackageId = prop.Name,
                    Version = ver,
                    Source = "mise"
                });
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Mise", "The answer could not be read", ex);
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("mise", ["outdated", "--json"], 20000, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure("mise", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseMiseOutdatedJson(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParseMiseOutdatedJson(string json)
    {
        var items = new List<PendingUpdateItem>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                    var curr = TryGetJsonString(prop.Value, "current") ?? "";
                    var latest = TryGetJsonString(prop.Value, "latest") ?? "";
                    if (string.IsNullOrWhiteSpace(latest) || curr == latest) continue;

                    items.Add(new PendingUpdateItem
                    {
                        Name = prop.Name,
                        Id = prop.Name,
                        CurrentVersion = curr,
                        AvailableVersion = latest,
                        Source = "mise"
                    });
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    if (el.ValueKind != JsonValueKind.Object) continue;
                    var name = TryGetJsonString(el, "name");
                    var curr = TryGetJsonString(el, "current") ?? "";
                    var latest = TryGetJsonString(el, "latest") ?? "";
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(latest) || curr == latest) continue;

                    items.Add(new PendingUpdateItem
                    {
                        Name = name,
                        Id = name,
                        CurrentVersion = curr,
                        AvailableVersion = latest,
                        Source = "mise"
                    });
                }
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Mise", "The answer could not be read", ex);
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("mise runtime ID", item.Id))
            : RunProcessExecutionAsync("mise", ["upgrade", item.Id.Trim()], $"mise upgrade {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("mise runtime ID", packageId))
            : RunProcessExecutionAsync("mise", ["uninstall", packageId.Trim()], $"mise uninstall {packageId.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("mise runtime ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("mise version", targetVersion))
        : RunProcessExecutionAsync("mise", ["use", "-g", $"{packageId.Trim()}@{targetVersion.Trim()}"], $"mise use -g {packageId.Trim()}@{targetVersion.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var res = await ProcessRunner.RunAsync("mise", ["--version"], 8000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
