using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed class GoToolAdapter : BasePackageAdapter
{
    public GoToolAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "go-tool";
    public override string DisplayName => "Go Installed Tools";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.UserScope;

    protected override string CliCommandName => "go";

    public override async Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        var result = new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true };
        var binDir = await ResolveGoBinDirectoryAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(binDir) || !Directory.Exists(binDir)) return result;

        foreach (var file in Directory.EnumerateFiles(binDir))
        {
            if (OperatingSystem.IsWindows() && !file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
            var res = await ProcessRunner.RunAsync("go", ["version", "-m", file], AnswerTimeoutMs, ct).ConfigureAwait(false);
            if (!res.Started || res.ExitCode != 0) continue;

            var parsed = ParseGoVersionModuleOutput(res.StdOut, Path.GetFileNameWithoutExtension(file), file);
            if (parsed is not null) result.Applications.Add(parsed);
        }

        return result;
    }

    public static InstalledApplication? ParseGoVersionModuleOutput(string output, string binaryName, string installPath)
    {
        string? pkgPath = null;
        string? modPath = null;
        string? version = null;
        foreach (var raw in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var cols = raw.Trim().Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length >= 2 && cols[0] == "path") pkgPath ??= cols[1];
            else if (cols.Length >= 3 && cols[0] == "mod")
            {
                modPath = cols[1];
                version = cols[2];
                break;
            }
        }
        var effectiveId = pkgPath ?? modPath;
        if (string.IsNullOrWhiteSpace(effectiveId)) return null;
        return new InstalledApplication
        {
            Name = binaryName,
            PackageId = effectiveId,
            Version = version is null or "(devel)" ? string.Empty : version.TrimStart('v'),
            Source = "go-tool",
            InstallLocation = installPath
        };
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        return await CheckAgainstRegistryAsync(
            installed, "Go tools", "proxy.golang.org",
            id => FindLatestAsync(id, ct),
            null, ct).ConfigureAwait(false);
    }

    private async Task<string?> FindLatestAsync(string package, CancellationToken ct)
    {
        foreach (var module in PossibleModules(package))
        {
            if (await PackageRegistryHttpClient.GetGoProxyLatestVersionAsync(module, Logger, ct).ConfigureAwait(false) is { } latest) return latest.TrimStart('v');
        }

        return null;
    }

    /// <summary>A program can be in a subfolder of its module. Go itself looks for the longest path that is a module.</summary>
    internal static IEnumerable<string> PossibleModules(string package)
    {
        for (var path = package; path.Contains('/'); path = path[..path.LastIndexOf('/')]) yield return path;
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(item.Id))
        {
            return Task.FromResult(InvalidTargetResult("Go package path", item.Id));
        }
        return RunProcessExecutionAsync("go", ["install", $"{item.Id.Trim()}@latest"], $"go install {item.Id.Trim()}@latest", onOutputLine, ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId))
        {
            return Task.FromResult(InvalidTargetResult("Go package path", packageId));
        }
        if (!IsSafeVersion(targetVersion))
        {
            return Task.FromResult(InvalidTargetResult("Go version", targetVersion));
        }
        var cleanVer = targetVersion.Trim().TrimStart('v');
        return RunProcessExecutionAsync("go", ["install", $"{packageId.Trim()}@v{cleanVer}"], $"go rollback {packageId.Trim()}@{cleanVer}", onOutputLine, ct);
    }

    public override async Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId))
        {
            return InvalidTargetResult("Go package path", packageId);
        }

        // The file name is not always the last part of the path, so the program is looked up in the list
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (installed.Applications.Find(a => string.Equals(a.PackageId, packageId.Trim(), StringComparison.Ordinal))?.InstallLocation is not { } candidate)
        {
            return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = $"No program of {packageId.Trim()} was found." };
        }

        var exeName = Path.GetFileName(candidate);
        if ((File.GetAttributes(candidate) & FileAttributes.ReparsePoint) != 0)
        {
            return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = $"'{exeName}' is only a link to another file, so it was not deleted." };
        }

        File.Delete(candidate);
        onOutputLine?.Invoke($"Removed {candidate}");
        return new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = $"{exeName} was removed." };
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        return (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications.Exists(a => string.Equals(a.PackageId, packageId.Trim(), StringComparison.Ordinal));
    }

    private static async Task<string?> ResolveGoBinDirectoryAsync(CancellationToken ct)
    {
        var own = await ProcessRunner.RunAsync("go", ["env", "GOBIN"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (own is { Started: true, ExitCode: 0 } && own.StdOut.Trim() is { Length: > 0 } gobin) return gobin;

        var res = await ProcessRunner.RunAsync("go", ["env", "GOPATH"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (res.Started && res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StdOut))
        {
            var firstGopath = res.StdOut.Trim()
                .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(firstGopath))
            {
                return Path.Combine(firstGopath, "bin");
            }
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "go", "bin");
    }
}
