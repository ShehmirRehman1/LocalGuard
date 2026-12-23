using System.Diagnostics;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Adapters;

public sealed class PackageAdapterRegistry
{
    private readonly List<IPackageManagerAdapter> _adapters;
    private readonly ILocalGuardLogger _logger;

    public PackageAdapterRegistry(IEnumerable<IPackageManagerAdapter> adapters, ILocalGuardLogger logger)
    {
        _adapters = adapters.ToList();
        _logger = logger;
    }

    public static PackageAdapterRegistry CreateDefault(ILocalGuardLogger logger)
    {
        var adapters = new IPackageManagerAdapter[]
        {
            new WinGetAdapter(logger),
            new MicrosoftStoreAdapter(logger),
            new WindowsUpdateAdapter(logger),
            new ChocolateyAdapter(logger),
            new ScoopAdapter(logger),
            new WslAdapter(logger),
            new PowerShellModuleAdapter(logger),
            new NpmAdapter(logger),
            new PnpmAdapter(logger),
            new BunAdapter(logger),
            new DenoAdapter(logger),
            new PipAdapter(logger),
            new PipxAdapter(logger),
            new UvAdapter(logger),
            new MiseAdapter(logger),
            new NativeAiCliAdapter(logger),
            new CargoAdapter(logger),
            new RustupAdapter(logger),
            new DotnetToolAdapter(logger),
            new GoToolAdapter(logger),
            new PoetryAdapter(logger),
            new ComposerAdapter(logger),
            new GemAdapter(logger),
            new VsCodeExtensionAdapter(logger),
            new GhExtensionAdapter(logger),
            new HomebrewAdapter(logger),
            new MacSoftwareUpdateAdapter(logger),
            new AptAdapter(logger),
            new DnfAdapter(logger),
            new PacmanAdapter(logger),
            new SnapAdapter(logger),
            new FlatpakAdapter(logger)
        };
        return new PackageAdapterRegistry(adapters, logger);
    }

    public IReadOnlyList<IPackageManagerAdapter> GetSupportedAdapters() =>
        _adapters.Where(a => a.IsSupportedOnCurrentOs()).ToList();

    public IPackageManagerAdapter? FindAdapter(string? sourceOrId)
    {
        if (string.IsNullOrWhiteSpace(sourceOrId)) return null;
        var clean = sourceOrId.Split(':')[0];
        return _adapters.FirstOrDefault(a =>
            a.Id.Equals(clean, StringComparison.OrdinalIgnoreCase) ||
            a.DisplayName.Equals(clean, StringComparison.OrdinalIgnoreCase));
    }

    public async Task<(List<InstalledApplication> Apps, List<string> Managers, List<string> Notes, List<AdapterHealthRecord> Diagnostics)> DiscoverAllAsync(
        CancellationToken ct)
    {
        var supported = GetSupportedAdapters();
        var tasks = supported.Select(async adapter =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!await adapter.IsAvailableAsync(ct).ConfigureAwait(false))
                {
                    sw.Stop();
                    return (Result: (AdapterDiscoveryResult?)null, Health: new AdapterHealthRecord
                    {
                        AdapterId = adapter.Id,
                        Phase = "Discover",
                        Succeeded = true,
                        DurationMs = sw.ElapsedMilliseconds,
                        ItemCount = 0,
                        ErrorMessage = "Not installed on this machine"
                    });
                }

                var result = await adapter.DiscoverInstalledAsync(ct).ConfigureAwait(false);
                sw.Stop();
                var health = new AdapterHealthRecord
                {
                    AdapterId = adapter.Id,
                    Phase = "Discover",
                    Succeeded = !result.DiscoveryFailed,
                    DurationMs = sw.ElapsedMilliseconds,
                    ItemCount = result.Applications.Count,
                    ErrorMessage = result.Note
                };
                _logger.LogAdapterDiagnostic(health);
                return (Result: (AdapterDiscoveryResult?)result, Health: health);
            }
            catch (Exception ex)
            {
                sw.Stop();
                var msg = SecretRedactor.Redact(ex.Message);
                _logger.Warn(adapter.Id, "Discovery adapter failed", ex);
                var health = new AdapterHealthRecord
                {
                    AdapterId = adapter.Id,
                    Phase = "Discover",
                    Succeeded = false,
                    DurationMs = sw.ElapsedMilliseconds,
                    ItemCount = 0,
                    ErrorMessage = msg
                };
                _logger.LogAdapterDiagnostic(health);
                return (Result: (AdapterDiscoveryResult?)null, Health: health);
            }
        }).ToList();

        var completed = await Task.WhenAll(tasks).ConfigureAwait(false);
        var apps = new List<InstalledApplication>();
        var managers = new List<string>();
        var notes = new List<string>();
        var diagnostics = new List<AdapterHealthRecord>();

        foreach (var (res, health) in completed)
        {
            diagnostics.Add(health);
            if (res is null) continue;
            if (res.IsAvailable) managers.Add(res.AdapterId);
            apps.AddRange(res.Applications);
            if (!string.IsNullOrWhiteSpace(res.Note)) notes.Add(res.Note);
        }

        return (apps, managers.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), notes, diagnostics);
    }

    public async Task<(List<PendingUpdateItem> Updates, List<string> Notes, List<AdapterHealthRecord> Diagnostics)> CheckAllOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var supported = GetSupportedAdapters()
            .Where(a => a.Capabilities.HasFlag(AdapterCapabilities.CheckOutdated))
            .ToList();

        var tasks = supported.Select(async adapter =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                if (!await adapter.IsAvailableAsync(ct).ConfigureAwait(false))
                {
                    sw.Stop();
                    return (Result: (AdapterUpdateCheckResult?)null, Health: new AdapterHealthRecord
                    {
                        AdapterId = adapter.Id,
                        Phase = "CheckOutdated",
                        Succeeded = true,
                        DurationMs = sw.ElapsedMilliseconds,
                        ItemCount = 0,
                        ErrorMessage = "Not installed"
                    });
                }

                var result = await adapter.CheckOutdatedAsync(runningLocks, ct).ConfigureAwait(false);
                sw.Stop();
                var health = new AdapterHealthRecord
                {
                    AdapterId = adapter.Id,
                    Phase = "CheckOutdated",
                    Succeeded = !result.CheckFailed,
                    DurationMs = sw.ElapsedMilliseconds,
                    ItemCount = result.PendingUpdates.Count,
                    ErrorMessage = result.Note
                };
                _logger.LogAdapterDiagnostic(health);
                return (Result: (AdapterUpdateCheckResult?)result, Health: health);
            }
            catch (Exception ex)
            {
                sw.Stop();
                var msg = SecretRedactor.Redact(ex.Message);
                _logger.Warn(adapter.Id, "Outdated check adapter failed", ex);
                var health = new AdapterHealthRecord
                {
                    AdapterId = adapter.Id,
                    Phase = "CheckOutdated",
                    Succeeded = false,
                    DurationMs = sw.ElapsedMilliseconds,
                    ItemCount = 0,
                    ErrorMessage = msg
                };
                _logger.LogAdapterDiagnostic(health);
                return (Result: (AdapterUpdateCheckResult?)null, Health: health);
            }
        }).ToList();

        var completed = await Task.WhenAll(tasks).ConfigureAwait(false);
        var updates = new List<PendingUpdateItem>();
        var notes = new List<string>();
        var diagnostics = new List<AdapterHealthRecord>();

        foreach (var (res, health) in completed)
        {
            diagnostics.Add(health);
            if (res is null) continue;
            foreach (var upd in res.PendingUpdates)
            {
                upd.IsPreRelease = upd.IsPreRelease || VersionStabilityFilter.IsPreReleaseVersion(upd.AvailableVersion, upd.Source);
                upd.ReleaseNotesUrl ??= VersionStabilityFilter.BuildPackageInfoUrl(upd.Source, upd.Id);
                updates.Add(upd);
            }
            if (!string.IsNullOrWhiteSpace(res.Note)) notes.Add(res.Note);
        }

        return (updates, notes, diagnostics);
    }
}
