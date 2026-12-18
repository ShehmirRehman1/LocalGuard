using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class PowerShellModuleAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeModuleNameRegex();

    [GeneratedRegex(@"^[0-9][0-9A-Za-z._\-]{0,63}$", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePsVersionRegex();

    public PowerShellModuleAdapter(ILocalGuardLogger logger) : base(logger) { }

    public static bool IsSafeModuleName(string? name) =>
        !string.IsNullOrWhiteSpace(name) &&
        !name.Contains("..", StringComparison.Ordinal) &&
        SafeModuleNameRegex().IsMatch(name.Trim());

    private static bool IsSafePsVersion(string? version) =>
        !string.IsNullOrWhiteSpace(version) &&
        !version.Contains("..", StringComparison.Ordinal) &&
        SafePsVersionRegex().IsMatch(version.Trim());

    public override string Id => "PowerShellModule";
    public override string DisplayName => "PowerShell Modules";
    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated |
        AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback |
        AdapterCapabilities.Uninstall | AdapterCapabilities.SmokeVerify |
        AdapterCapabilities.RequiresElevation;

    public override Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);

    public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct)
    {
        return Task.Run(() =>
        {
            var result = new AdapterDiscoveryResult { AdapterId = Id };
            var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var moduleRoots = new List<string>
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PowerShell", "Modules"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "WindowsPowerShell", "Modules")
            };

            if (OperatingSystem.IsWindows())
                moduleRoots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "Modules"));
            else
                moduleRoots.Add(Path.Combine(userProfile, ".local", "share", "powershell", "Modules"));

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in moduleRoots.Where(Directory.Exists))
            {
                try
                {
                    foreach (var modDir in Directory.EnumerateDirectories(root))
                    {
                        var name = Path.GetFileName(modDir);
                        if (!IsSafeModuleName(name)) continue;
                        var latestVersion = Directory.EnumerateDirectories(modDir)
                            .Select(Path.GetFileName)
                            .Where(v => !string.IsNullOrWhiteSpace(v))
                            .Select(v => v!)
                            .OrderByDescending(v => v, Comparer<string>.Create((a, b) => PackageRegistryHttpClient.CompareVersions(a, b)))
                            .FirstOrDefault() ?? string.Empty;
                        if (seen.Add($"{name}|{latestVersion}"))
                        {
                            result.Applications.Add(new InstalledApplication
                            {
                                Name = name,
                                PackageId = name,
                                Version = latestVersion,
                                Source = Id,
                                InstallLocation = modDir
                            });
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warn(Id, $"Failed enumerating PowerShell module root {root}", ex);
                }
            }

            result.IsAvailable = result.Applications.Count > 0;
            return result;
        }, ct);
    }

    public override async Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);
        if (installed.Applications.Count == 0) return result;

        // Deduplicate by module name keeping highest installed version
        var allDistinct = installed.Applications
            .Where(a => IsSafeModuleName(a.PackageId))
            .GroupBy(a => a.PackageId!, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderByDescending(a => a.Version, Comparer<string>.Create((x, y) => PackageRegistryHttpClient.CompareVersions(x, y))).First())
            .ToList();

        if (allDistinct.Count > 25)
        {
            result.Note = $"Checked first 25 of {allDistinct.Count} PowerShell modules against PSGallery.";
        }

        var distinctModules = allDistinct.Take(25).ToList();

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new System.Collections.Concurrent.ConcurrentBag<PendingUpdateItem>();

        var tasks = distinctModules.Select(async mod =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = await PackageRegistryHttpClient
                    .GetPowerShellGalleryLatestVersionAsync(mod.PackageId!, Logger, ct)
                    .ConfigureAwait(false);

                if (latest is not null && PackageRegistryHttpClient.IsNewerVersion(mod.Version, latest))
                {
                    pending.Add(new PendingUpdateItem
                    {
                        Name = mod.Name,
                        Id = mod.PackageId!,
                        CurrentVersion = mod.Version,
                        AvailableVersion = latest,
                        Source = Id,
                        RequiresElevation = OperatingSystem.IsWindows(),
                        SuggestedBrokerAction = OperatingSystem.IsWindows() ? BrokerActionId.PowerShellUpdateModule : null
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
        if (!IsSafeModuleName(item.Id))
        {
            return Task.FromResult(InvalidTargetResult("PowerShell module name", item.Id));
        }

        var moduleName = item.Id.Trim();
        if (OperatingSystem.IsWindows())
        {
            return RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.PowerShellUpdateModule,
                moduleName,
                null,
                $"Update PowerShell module {item.Name}",
                $"PowerShell Update-Module {moduleName}",
                onOutputLine,
                ct);
        }

        return RunProcessExecutionAsync(
            "pwsh",
            ["-NoProfile", "-Command", "& { param([string]$m) Update-Module -Name $m -AcceptLicense -Force }", moduleName],
            $"Update PowerShell module {moduleName}",
            onOutputLine,
            ct);
    }

    public override Task<AdapterExecutionResult> UninstallAsync(
        string packageId,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafeModuleName(packageId))
        {
            return Task.FromResult(InvalidTargetResult("PowerShell module name", packageId));
        }

        var moduleName = packageId.Trim();
        if (OperatingSystem.IsWindows())
        {
            return RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.PowerShellUninstallModule,
                moduleName,
                null,
                $"Uninstall PowerShell module {moduleName}",
                $"PowerShell Uninstall-Module {moduleName}",
                onOutputLine,
                ct);
        }

        return RunProcessExecutionAsync(
            "pwsh",
            ["-NoProfile", "-Command", "& { param([string]$m) Uninstall-Module -Name $m -AllVersions -Force }", moduleName],
            $"Uninstall PowerShell module {moduleName}",
            onOutputLine,
            ct);
    }

    public override Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafeModuleName(packageId))
        {
            return Task.FromResult(InvalidTargetResult("PowerShell module name", packageId));
        }
        if (!IsSafePsVersion(targetVersion))
        {
            return Task.FromResult(InvalidTargetResult("PowerShell module version", targetVersion));
        }

        var moduleName = packageId.Trim();
        var ver = targetVersion.Trim();
        if (OperatingSystem.IsWindows())
        {
            return RunSingleBrokerStepAsync(
                broker,
                BrokerActionId.PowerShellRollbackModule,
                moduleName,
                ver,
                $"Rollback PowerShell module {moduleName} to {ver}",
                $"PowerShell Install-Module {moduleName} -RequiredVersion {ver}",
                onOutputLine,
                ct);
        }

        return RunProcessExecutionAsync(
            "pwsh",
            ["-NoProfile", "-Command", "& { param([string]$m, [string]$v) Install-Module -Name $m -RequiredVersion $v -Force -AllowClobber -AcceptLicense }", moduleName, ver],
            $"Rollback PowerShell module {moduleName} to {ver}",
            onOutputLine,
            ct);
    }

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafeModuleName(packageId)) return false;
        if (!ProcessRunner.CommandExists("pwsh")) return true;
        var res = await ProcessRunner.RunAsync(
            "pwsh",
            ["-NoProfile", "-Command", "& { param([string]$m) if (Get-Module -ListAvailable -Name $m) { exit 0 } else { exit 1 } }", packageId.Trim()],
            10000,
            ct).ConfigureAwait(false);
        return res.Started && res.ExitCode == 0;
    }
}
