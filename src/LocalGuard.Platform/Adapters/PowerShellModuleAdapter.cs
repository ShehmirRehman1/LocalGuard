using LocalGuard.Core.Guide;
using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

public sealed partial class PowerShellModuleAdapter : BasePackageAdapter
{
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeModuleNameRegex();

    [GeneratedRegex(@"^[0-9][0-9A-Za-z._\-]{0,63}\z", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePsVersionRegex();

    private static readonly string ForEveryone = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    private readonly IReadOnlyList<string> _roots;

    public PowerShellModuleAdapter(ILocalGuardLogger logger) : this(logger, FindRoots()) { }

    internal PowerShellModuleAdapter(ILocalGuardLogger logger, IReadOnlyList<string> roots) : base(logger) => _roots = roots;

    private static string[] FindRoots()
    {
        var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        return OperatingSystem.IsWindows()
            ? [Path.Combine(documents, "PowerShell", "Modules"), Path.Combine(documents, "WindowsPowerShell", "Modules"), Path.Combine(ForEveryone, "PowerShell", "Modules"), Path.Combine(ForEveryone, "WindowsPowerShell", "Modules")]
            : [Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "share", "powershell", "Modules")];
    }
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
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in _roots.Where(Directory.Exists))
            {
                try
                {
                    foreach (var modDir in Directory.EnumerateDirectories(root))
                    {
                        var name = Path.GetFileName(modDir);
                        if (!IsSafeModuleName(name)) continue;
                        var latestVersion = Directory.EnumerateDirectories(modDir)
                            .Select(Path.GetFileName)
                            .Where(v => v is { Length: > 0 } && char.IsAsciiDigit(v[0])) // others are translations and parts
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
        var installed = await DiscoverInstalledAsync(ct).ConfigureAwait(false);

        // Deduplicate by module name keeping highest installed version
        installed.Applications = installed.Applications
            .Where(a => IsSafeModuleName(a.PackageId))
            .GroupBy(a => a.PackageId!, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderByDescending(a => a.Version, Comparer<string>.Create(PackageRegistryHttpClient.CompareVersions)).First())
            .ToList();

        // PowerShell can only update what it installed itself, and it leaves this file as a mark
        var others = installed.Applications.RemoveAll(a => !File.Exists(Path.Combine(a.InstallLocation!, a.Version, "PSGetModuleInfo.xml")));
        if (others > 0) RunContext.Current?.Check?.Limit($"{Words.Count(others, "PowerShell module")} came with Windows or another program, which also updates them.");

        return await CheckAgainstRegistryAsync(
            installed, "PowerShell modules", "PSGallery",
            id => PackageRegistryHttpClient.GetPowerShellGalleryLatestVersionAsync(id, Logger, ct),
            item =>
            {
                var isForEveryone = IsForEveryone(installed.Applications.Find(a => a.PackageId == item.Id));
                item.RequiresElevation = isForEveryone;
                item.SuggestedBrokerAction = isForEveryone ? BrokerActionId.PowerShellUpdateModule : null;
            },
            ct).ConfigureAwait(false);
    }

    private static bool IsForEveryone(InstalledApplication? module) =>
        OperatingSystem.IsWindows() && module?.InstallLocation?.StartsWith(ForEveryone + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>A module of this account is changed without administrator permission, by the PowerShell that it belongs to.</summary>
    private async Task<AdapterExecutionResult> ChangeAsync(string name, string? version, string script, BrokerActionId asAdministrator, string label, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
    {
        var found = (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications
            .Where(a => name.Equals(a.PackageId, StringComparison.OrdinalIgnoreCase))
            .MaxBy(a => a.Version, Comparer<string>.Create(PackageRegistryHttpClient.CompareVersions));
        if (IsForEveryone(found)) return await RunSingleBrokerStepAsync(broker, asAdministrator, name, version, label, label, onOutputLine, ct).ConfigureAwait(false);

        var isForWindowsPowerShell = found?.InstallLocation?.Contains("WindowsPowerShell", StringComparison.OrdinalIgnoreCase) == true;
        return await RunProcessExecutionAsync(isForWindowsPowerShell ? "powershell" : "pwsh", ["-NoProfile", "-Command", script], label, onOutputLine, ct).ConfigureAwait(false);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
        !IsSafeModuleName(item.Id)
            ? Task.FromResult(InvalidTargetResult("PowerShell module name", item.Id))
            : ChangeAsync(item.Id.Trim(), null, PowerShellModuleScripts.Update(item.Id), BrokerActionId.PowerShellUpdateModule, $"Update PowerShell module {item.Id.Trim()}", broker, onOutputLine, ct);

    public override Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
        !IsSafeModuleName(packageId)
            ? Task.FromResult(InvalidTargetResult("PowerShell module name", packageId))
            : ChangeAsync(packageId.Trim(), null, PowerShellModuleScripts.Uninstall(packageId), BrokerActionId.PowerShellUninstallModule, $"Uninstall PowerShell module {packageId.Trim()}", broker, onOutputLine, ct);

    public override Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
        !IsSafeModuleName(packageId) ? Task.FromResult(InvalidTargetResult("PowerShell module name", packageId))
        : !IsSafePsVersion(targetVersion) ? Task.FromResult(InvalidTargetResult("PowerShell module version", targetVersion))
        : ChangeAsync(packageId.Trim(), targetVersion.Trim(), PowerShellModuleScripts.GoBack(packageId, targetVersion, forEveryone: false), BrokerActionId.PowerShellRollbackModule, $"Rollback PowerShell module {packageId.Trim()} to {targetVersion.Trim()}", broker, onOutputLine, ct);

    public override async Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct)
    {
        if (!IsSafeModuleName(packageId)) return false;
        return (await DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications.Exists(a => packageId.Trim().Equals(a.PackageId, StringComparison.OrdinalIgnoreCase));
    }
}
