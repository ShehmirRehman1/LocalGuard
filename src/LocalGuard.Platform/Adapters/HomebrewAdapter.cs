using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class HomebrewAdapter : BasePackageAdapter
{
    public HomebrewAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "Homebrew";
    public override string DisplayName => "Homebrew";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Uninstall |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.UserScope;

    protected override string CliCommandName => "brew";
    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsMacOS() || OperatingSystem.IsLinux();

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var res = await ProcessRunner.RunAsync("brew", ["list", "--versions"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        foreach (var raw in res.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
                result.Applications.Add(new InstalledApplication { Name = parts[0], PackageId = parts[0], Version = parts[^1], Source = Id });
        }
        return result;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var res = await ProcessRunner.RunAsync("brew", ["outdated", "--json=v2"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure("Homebrew", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParseOutdatedJson(res.StdOut, Logger));
        return result;
    }

    public static List<PendingUpdateItem> ParseOutdatedJson(string json, ILocalGuardLogger? logger = null)
    {
        var items = new List<PendingUpdateItem>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return items;

            if (doc.RootElement.TryGetProperty("formulae", out var formulae) && formulae.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in formulae.EnumerateArray())
                {
                    if (f.ValueKind != JsonValueKind.Object || (f.TryGetProperty("pinned", out var pinned) && pinned.ValueKind == JsonValueKind.True)) continue;
                    var name = TryGetJsonString(f, "name") ?? string.Empty;
                    var curr = ReadNewestInstalledVersion(f);
                    var avail = TryGetJsonString(f, "current_version") ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        items.Add(new PendingUpdateItem { Name = name, Id = name, CurrentVersion = curr, AvailableVersion = avail, Source = "Homebrew" });
                    }
                }
            }

            if (doc.RootElement.TryGetProperty("casks", out var casks) && casks.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in casks.EnumerateArray())
                {
                    if (c.ValueKind != JsonValueKind.Object) continue;
                    var name = TryGetJsonString(c, "name") ?? TryGetJsonString(c, "token") ?? string.Empty;
                    var curr = ReadNewestInstalledVersion(c);
                    var avail = TryGetJsonString(c, "current_version") ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        items.Add(new PendingUpdateItem { Name = name, Id = name, CurrentVersion = curr, AvailableVersion = avail, Source = "Homebrew" });
                    }
                }
            }
        }
        catch (Exception ex)
        {
            (logger ?? RunContext.Log).Warn("Homebrew", "Failed parsing brew outdated JSON", ex);
        }
        return items;
    }

    private static string ReadNewestInstalledVersion(JsonElement entry)
    {
        if (!entry.TryGetProperty("installed_versions", out var iv)) return string.Empty;
        if (iv.ValueKind == JsonValueKind.String) return iv.GetString() ?? string.Empty;
        if (iv.ValueKind == JsonValueKind.Array && iv.GetArrayLength() > 0 && iv[iv.GetArrayLength() - 1].ValueKind == JsonValueKind.String)
        {
            return iv[iv.GetArrayLength() - 1].GetString() ?? string.Empty;
        }
        return string.Empty;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(item.Id)
            ? Task.FromResult(InvalidTargetResult("Homebrew package ID", item.Id))
            : RunProcessExecutionAsync("brew", ["upgrade", "--", item.Id.Trim()], $"brew upgrade {item.Id.Trim()}", onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        !IsSafePackageId(packageId)
            ? Task.FromResult(InvalidTargetResult("Homebrew package ID", packageId))
            : RunProcessExecutionAsync("brew", ["uninstall", "--", packageId.Trim()], $"brew uninstall {packageId.Trim()}", onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var res = await ProcessRunner.RunAsync("brew", ["list", "--versions", "--", packageId.Trim()], AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
