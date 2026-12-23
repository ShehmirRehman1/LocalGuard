using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Universal;

public sealed class RegistryUpdateProvider : IUpdateProvider
{
    private readonly PackageAdapterRegistry _registry;

    public RegistryUpdateProvider(PackageAdapterRegistry registry)
    {
        _registry = registry;
    }

    private volatile IReadOnlyList<AdapterHealthRecord> _lastAdapterDiagnostics = [];
    public IReadOnlyList<AdapterHealthRecord> LastAdapterDiagnostics => _lastAdapterDiagnostics;

    public async Task<UpdateSummary> CheckUpdatesAsync(
        bool includeOnlineChecks,
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken cancellationToken)
    {
        var summary = new UpdateSummary { OnlineChecksPerformed = includeOnlineChecks };
        if (!includeOnlineChecks)
        {
            summary.Notes.Add("Offline scan mode active. Enable 'Online Updates' to query all supported ecosystem catalogs.");
            return summary;
        }

        var (updates, notes, diagnostics) = await _registry.CheckAllOutdatedAsync(runningLocks, cancellationToken).ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();
        summary.PendingUpdates = updates;
        summary.Notes.AddRange(notes);
        summary.FailedChecks = diagnostics
            .Where(d => !d.Succeeded)
            .Select(d => _registry.FindAdapter(d.AdapterId)?.DisplayName ?? d.AdapterId)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        return summary;
    }
}
