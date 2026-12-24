using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class MiseAdapter : BasePackageAdapter
{
    private readonly Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> _mise;

    public MiseAdapter(ILocalGuardLogger logger) : this(logger, (arguments, timeoutMs, ct) => ProcessRunner.RunAsync("mise", arguments, timeoutMs, ct)) { }

    internal MiseAdapter(ILocalGuardLogger logger, Func<IReadOnlyList<string>, int, CancellationToken, Task<ProcessRunResult>> mise) : base(logger) => _mise = mise;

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
        var res = await _mise(["ls", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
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
                    if (entry.TryGetProperty("installed", out var there) && there.ValueKind == JsonValueKind.False) continue; // only named in the settings of mise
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
        var res = await _mise(["outdated", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure("mise", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseMiseOutdatedJson(res.StdOut));
        var held = await _mise(["outdated", "--bump", "--json"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (held is { Started: true, TimedOut: false, ExitCode: 0 }) result.Note = DescribeHeldBack(held.StdOut);
        if (result.Note is not null) RunContext.Current?.Check?.Limit(result.Note);
        return result;
    }

    /// <summary>mise never offers more than its settings ask for. After going back, they ask for the old version.</summary>
    internal static string? DescribeHeldBack(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(json) ? "{}" : json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            var held = doc.RootElement.EnumerateObject()
                .Where(p => p.Value.ValueKind == JsonValueKind.Object && TryGetJsonString(p.Value, "bump") is not null && TryGetJsonString(p.Value, "current") is not null)
                .Select(p => $"{p.Name} {TryGetJsonString(p.Value, "current")} (newest: {TryGetJsonString(p.Value, "latest")})").ToList();
            return held.Count == 0 ? null : $"The settings of mise hold back: {string.Join(", ", held)}. To change that, use 'mise use -g name@latest'.";
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Mise", "The list of held tools could not be read", ex);
            return null;
        }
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
                    if (curr.Length == 0 || string.IsNullOrWhiteSpace(latest) || curr == latest) continue;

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

    private async Task<AdapterExecutionResult> ChangeAsync(string[] arguments, Action<string>? onOutputLine, CancellationToken ct) =>
        ToExecutionResult(await _mise(arguments, ChangeTimeoutMs, ct).ConfigureAwait(false), $"mise {string.Join(' ', arguments)}", onOutputLine);

    /// <summary>One command forgets the tool, the other deletes it. The first alone leaves its files, the second alone lets mise ask for it again.</summary>
    private async Task<AdapterExecutionResult> UninstallAsync(string id, Action<string>? onOutputLine, CancellationToken ct)
    {
        var forgotten = await ChangeAsync(["unuse", "-g", id], onOutputLine, ct).ConfigureAwait(false);
        var deleted = await ChangeAsync(["uninstall", "--all", id], onOutputLine, ct).ConfigureAwait(false);

        var now = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (now.DiscoveryFailed) return forgotten.Succeeded ? deleted : forgotten;
        deleted.Succeeded = !now.Applications.Exists(a => id.Equals(a.PackageId, StringComparison.OrdinalIgnoreCase));
        deleted.ExitCode = deleted.Succeeded ? 0 : Math.Max(deleted.ExitCode, 1);
        deleted.Summary = deleted.Succeeded ? $"{id} was removed from mise." : $"{id} is still there. {deleted.Summary}";
        return deleted;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("mise runtime ID", item.Id))
            : ChangeAsync(["upgrade", item.Id.Trim()], onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("mise runtime ID", packageId))
            : UninstallAsync(packageId.Trim(), onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId) ? Task.FromResult(InvalidTargetResult("mise runtime ID", packageId))
        : !IsSafeVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("mise version", targetVersion))
        : ChangeAsync(["use", "-g", $"{packageId.Trim()}@{targetVersion.Trim()}"], onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        var res = await _mise(["--version"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
