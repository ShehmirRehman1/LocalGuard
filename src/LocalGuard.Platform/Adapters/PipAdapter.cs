using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class PipAdapter : BasePackageAdapter
{
    public PipAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "pip";
    public override string DisplayName => "Python pip Packages";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    private string? ResolvePythonOrPip(out bool viaPythonModule)
    {
        if (ProcessRunner.CommandExists("pip"))
        {
            viaPythonModule = false;
            return "pip";
        }
        if (ProcessRunner.CommandExists("pip3"))
        {
            viaPythonModule = false;
            return "pip3";
        }
        if (ProcessRunner.CommandExists("python"))
        {
            viaPythonModule = true;
            return "python";
        }
        viaPythonModule = false;
        return null;
    }

    /// <summary>On Windows pip refuses to change itself unless Python starts it, because pip.exe would be in use.</summary>
    private string ResolveForChange(string id, out bool viaPythonModule)
    {
        var exe = ResolvePythonOrPip(out viaPythonModule) ?? "pip";
        if (viaPythonModule || !OperatingSystem.IsWindows() || !id.Equals("pip", StringComparison.OrdinalIgnoreCase) || ProcessRunner.ResolveExecutable(exe) is not { } pip) return exe;
        // pip.exe is in the Scripts folder next to python.exe, or beside it in a virtual environment
        var scripts = Path.GetDirectoryName(pip)!;
        var python = new[] { Path.Combine(scripts, "python.exe"), Path.Combine(scripts, "..", "python.exe") }.Select(Path.GetFullPath).FirstOrDefault(File.Exists);
        viaPythonModule = python is not null;
        return python ?? exe;
    }

    public override Task<bool> IsAvailableAsync(CancellationToken ct) =>
        Task.FromResult(ResolvePythonOrPip(out _) is not null);

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var exe = ResolvePythonOrPip(out var viaModule);
        if (exe is null) return result;

        var args = viaModule ? new[] { "-m", "pip", "list", "--format=json" } : new[] { "list", "--format=json" };
        var res = await ProcessRunner.RunAsync(exe, args, AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure(DisplayName, res) is { } failure) return FailedDiscovery(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.Applications = ParsePipListJson(res.StdOut);
        return result;
    }

    public static List<InstalledApplication> ParsePipListJson(string json)
    {
        var list = new List<InstalledApplication>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return list;
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                var name = TryGetJsonString(el, "name");
                var ver = TryGetJsonString(el, "version") ?? "";
                if (!string.IsNullOrWhiteSpace(name))
                    list.Add(new InstalledApplication { Name = name, PackageId = name, Version = ver, Source = "pip" });
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Pip", "The answer could not be read", ex);
        }
        return list;
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var exe = ResolvePythonOrPip(out var viaModule);
        if (exe is null) return result;

        var args = viaModule ? new[] { "-m", "pip", "list", "--outdated", "--format=json" } : new[] { "list", "--outdated", "--format=json" };
        var res = await ProcessRunner.RunAsync(exe, args, AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeJsonCheckFailure("pip", res) is { } failure) return FailedCheck(failure);
        if (string.IsNullOrWhiteSpace(res.StdOut)) return result;

        result.PendingUpdates.AddRange(ParsePipOutdatedJson(res.StdOut));
        return result;
    }

    public static List<PendingUpdateItem> ParsePipOutdatedJson(string json)
    {
        var items = new List<PendingUpdateItem>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return items;
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                var name = TryGetJsonString(el, "name");
                var curr = TryGetJsonString(el, "version") ?? "";
                var latest = TryGetJsonString(el, "latest_version") ?? "";
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(latest)) continue;

                items.Add(new PendingUpdateItem
                {
                    Name = name,
                    Id = name,
                    CurrentVersion = curr,
                    AvailableVersion = latest,
                    Source = "pip"
                });
            }
        }
        catch (JsonException ex)
        {
            RunContext.Log.Warn("Pip", "The answer could not be read", ex);
        }
        return items;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id)) return Task.FromResult(InvalidTargetResult("pip package ID", item.Id));
        var id = item.Id.Trim();
        var exe = ResolveForChange(id, out var viaModule);
        var args = viaModule
            ? new[] { "-m", "pip", "install", "--upgrade", "--", id }
            : new[] { "install", "--upgrade", "--", id };
        return RunProcessExecutionAsync(exe, args, $"pip install --upgrade {id}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return Task.FromResult(InvalidTargetResult("pip package ID", packageId));
        if (!IsSafeVersion(targetVersion)) return Task.FromResult(InvalidTargetResult("pip version", targetVersion));
        var id = packageId.Trim();
        var ver = targetVersion.Trim();
        var exe = ResolveForChange(id, out var viaModule);
        var args = viaModule
            ? new[] { "-m", "pip", "install", "--", $"{id}=={ver}" }
            : new[] { "install", "--", $"{id}=={ver}" };
        return RunProcessExecutionAsync(exe, args, $"pip rollback {id}=={ver}", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return Task.FromResult(InvalidTargetResult("pip package ID", packageId));
        var id = packageId.Trim();
        var exe = ResolvePythonOrPip(out var viaModule) ?? "pip";
        var args = viaModule
            ? new[] { "-m", "pip", "uninstall", "-y", "--", id }
            : new[] { "uninstall", "-y", "--", id };
        return RunProcessExecutionAsync(exe, args, $"pip uninstall -y {id}", onOutputLine, ct);
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var exe = ResolvePythonOrPip(out var viaModule);
        if (exe is null) return false;
        var id = packageId.Trim();
        var args = viaModule ? new[] { "-m", "pip", "show", "--", id } : new[] { "show", "--", id };
        var res = await ProcessRunner.RunAsync(exe, args, AnswerTimeoutMs, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
