using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class GoToolAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^[A-Za-z0-9._\-]+$", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeGoLeafRegex();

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

        foreach (var file in Directory.EnumerateFiles(binDir).Take(40))
        {
            if (OperatingSystem.IsWindows() && !file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
            var res = await ProcessRunner.RunAsync("go", ["version", "-m", file], 6000, ct).ConfigureAwait(false);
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
            Version = version?.TrimStart('v') ?? string.Empty,
            Source = "go-tool",
            InstallLocation = installPath
        };
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (installed.Applications.Count == 0) return result;

        if (installed.Applications.Count > 20)
        {
            result.Note = $"Checked first 20 of {installed.Applications.Count} Go tools against proxy.golang.org.";
        }

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();
        var tasks = installed.Applications.Take(20).Select(async app =>
        {
            if (string.IsNullOrWhiteSpace(app.PackageId)) return;
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient.GetGoProxyLatestVersionAsync(app.PackageId, Logger, ct).ConfigureAwait(false);
                var cleanLatest = latest?.TrimStart('v');
                if (cleanLatest is not null && PackageRegistryHttpClient.IsNewerVersion(app.Version, cleanLatest))
                {
                    pending.Add(new PendingUpdateItem
                    {
                        Name = app.Name,
                        Id = app.PackageId,
                        CurrentVersion = app.Version,
                        AvailableVersion = cleanLatest,
                        Source = Id
                    });
                }
            }
            finally
            {
                gate.Release();
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);
        result.PendingUpdates.AddRange(pending.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase));
        return result;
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
        return RunProcessExecutionAsync("go", ["install", $"{item.Id.Trim()}@latest"], $"go install {item.Id.Trim()}@latest", onOutputLine, ct, timeoutMs: 600_000);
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
        return RunProcessExecutionAsync("go", ["install", $"{packageId.Trim()}@v{cleanVer}"], $"go rollback {packageId.Trim()}@{cleanVer}", onOutputLine, ct, timeoutMs: 600_000);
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

        var binDir = await ResolveGoBinDirectoryAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(binDir) || !Directory.Exists(binDir))
        {
            return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = "GOPATH bin directory not found." };
        }

        var binaryLeaf = packageId.Trim().Split('/').LastOrDefault() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(binaryLeaf) ||
            binaryLeaf is "." or ".." ||
            !SafeGoLeafRegex().IsMatch(binaryLeaf))
        {
            return InvalidTargetResult("Go binary leaf name", packageId);
        }

        var exeName = OperatingSystem.IsWindows() ? $"{binaryLeaf}.exe" : binaryLeaf;
        var fullBinDir = Path.GetFullPath(binDir);
        if (!fullBinDir.EndsWith(Path.DirectorySeparatorChar))
        {
            fullBinDir += Path.DirectorySeparatorChar;
        }
        var candidate = Path.GetFullPath(Path.Combine(fullBinDir, exeName));
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!candidate.StartsWith(fullBinDir, pathComparison))
        {
            return InvalidTargetResult("Go binary target path", packageId);
        }

        if (!File.Exists(candidate))
        {
            return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = $"Binary '{exeName}' not found in {binDir}." };
        }

        if ((File.GetAttributes(candidate) & FileAttributes.ReparsePoint) != 0)
        {
            return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = $"Refused deleting reparse-point binary '{exeName}'." };
        }

        File.Delete(candidate);
        onOutputLine?.Invoke($"Removed {candidate}");
        return new AdapterExecutionResult { Succeeded = true, ExitCode = 0, Summary = $"Removed Go binary {exeName}." };
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return false;
        var binDir = await ResolveGoBinDirectoryAsync(ct).ConfigureAwait(false);
        var leaf = packageId.Trim().Split('/').LastOrDefault();
        if (!string.IsNullOrWhiteSpace(binDir) && !string.IsNullOrWhiteSpace(leaf) && SafeGoLeafRegex().IsMatch(leaf))
        {
            var exeName = OperatingSystem.IsWindows() ? $"{leaf}.exe" : leaf;
            var candidate = Path.Combine(binDir, exeName);
            if (File.Exists(candidate)) return true;
        }
        var res = await ProcessRunner.RunAsync("go", ["version"], 6000, ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }

    private static async Task<string?> ResolveGoBinDirectoryAsync(CancellationToken ct)
    {
        var gobin = Environment.GetEnvironmentVariable("GOBIN");
        if (!string.IsNullOrWhiteSpace(gobin) && Directory.Exists(gobin)) return gobin;

        var res = await ProcessRunner.RunAsync("go", ["env", "GOPATH"], 6000, ct).ConfigureAwait(false);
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
