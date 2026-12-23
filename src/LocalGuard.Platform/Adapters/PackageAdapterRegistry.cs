using System.Diagnostics;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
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
            new WindowsDriverAdapter(logger),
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
        var completed = await Task.WhenAll(GetSupportedAdapters().Select(adapter => AskAsync(
            adapter,
            "Discover",
            ScanCheckCatalog.Installed(adapter.Id, adapter.DisplayName),
            () => adapter.DiscoverInstalledAsync(ct),
            r => (r.DiscoveryFailed, r.Applications.Count, r.Note),
            ct))).ConfigureAwait(false);

        var results = completed.Select(c => c.Result).OfType<AdapterDiscoveryResult>().ToList();
        return (
            [.. results.SelectMany(r => r.Applications)],
            [.. results.Where(r => r.IsAvailable).Select(r => r.AdapterId).Distinct(StringComparer.OrdinalIgnoreCase)],
            [.. results.Select(r => r.Note).OfType<string>().Where(n => n.Length > 0)],
            [.. completed.Select(c => c.Health)]);
    }

    public async Task<(List<PendingUpdateItem> Updates, List<string> Notes, List<AdapterHealthRecord> Diagnostics)> CheckAllOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        var completed = await Task.WhenAll(AdaptersWithUpdateCheck().Select(adapter => AskAsync(
            adapter,
            "CheckOutdated",
            ScanCheckCatalog.Outdated(adapter.Id, adapter.DisplayName),
            () => adapter.CheckOutdatedAsync(runningLocks, ct),
            r => (r.CheckFailed, r.PendingUpdates.Count, r.Note),
            ct))).ConfigureAwait(false);

        var results = completed.Select(c => c.Result).OfType<AdapterUpdateCheckResult>().ToList();
        var updates = results.SelectMany(r => r.PendingUpdates).ToList();
        foreach (var update in updates)
        {
            update.IsPreRelease = update.IsPreRelease || VersionStabilityFilter.IsPreReleaseVersion(update.AvailableVersion, update.Source);
            update.ReleaseNotesUrl ??= VersionStabilityFilter.BuildPackageInfoUrl(update.Source, update.Id);
        }

        return (updates, [.. results.Select(r => r.Note).OfType<string>().Where(n => n.Length > 0)], [.. completed.Select(c => c.Health)]);
    }

    /// <summary>Records that no manager was asked for updates, so the scan does not look as if all of them had answered.</summary>
    public void SkipUpdateChecks(string reason)
    {
        foreach (var adapter in AdaptersWithUpdateCheck())
        {
            var check = ScanCheckCatalog.Outdated(adapter.Id, adapter.DisplayName);
            RunContext.Current?.Ledger?.Expect(check);
            Checks.Run(check.Id, scope => scope.Skipped(reason));
        }
    }

    private IEnumerable<IPackageManagerAdapter> AdaptersWithUpdateCheck() =>
        GetSupportedAdapters().Where(a => a.Capabilities.HasFlag(AdapterCapabilities.CheckOutdated));

    private async Task<(T? Result, AdapterHealthRecord Health)> AskAsync<T>(
        IPackageManagerAdapter adapter,
        string phase,
        ScanCheck check,
        Func<Task<T>> ask,
        Func<T, (bool Failed, int Count, string? Note)> describe,
        CancellationToken ct) where T : class
    {
        var clock = Stopwatch.StartNew();
        var health = new AdapterHealthRecord { AdapterId = adapter.Id, Phase = phase, ErrorMessage = "The check stopped before it had an answer." };
        T? result = null;
        RunContext.Current?.Ledger?.Expect(check);
        await Checks.RunAsync(check.Id, async scope =>
        {
            try
            {
                if (!await adapter.IsAvailableAsync(ct).ConfigureAwait(false))
                {
                    (health.Succeeded, health.ErrorMessage) = (true, "Not installed on this machine");
                    scope.NotApplicable($"{adapter.DisplayName} is not installed on this PC.");
                    return;
                }

                result = await ask().ConfigureAwait(false);
                var (failed, count, note) = describe(result);
                scope.Found(count);
                if (failed) scope.CouldNotCheck(string.IsNullOrWhiteSpace(note) ? $"{adapter.DisplayName} gave no answer." : note);
                (health.Succeeded, health.ItemCount, health.ErrorMessage) = (!failed && (count > 0 || !scope.HasFailures), count, note);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _logger.Warn(adapter.Id, $"{adapter.DisplayName} stopped with an error", ex);
                health.ErrorMessage = SecretRedactor.Redact(ex.Message);
            }
        }).ConfigureAwait(false);

        health.DurationMs = clock.ElapsedMilliseconds;
        _logger.LogAdapterDiagnostic(health);
        return (result, health);
    }
}
