using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Universal;

public sealed class RegistryUpdateProvider : IUpdateProvider
{
    private readonly PackageAdapterRegistry _registry;
    private readonly Func<IReadOnlyList<PendingUpdateItem>, CancellationToken, Task>? _fillReleaseDates;

    public RegistryUpdateProvider(PackageAdapterRegistry registry, Func<IReadOnlyList<PendingUpdateItem>, CancellationToken, Task>? fillReleaseDates = null)
    {
        _registry = registry;
        _fillReleaseDates = fillReleaseDates;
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
            const string reason = "This scan did not use the internet, so nobody was asked for updates.";
            summary.Notes.Add(reason);
            _registry.SkipUpdateChecks(reason);
            Checks.Run("updates.summary", check => check.Skipped(reason));
            return summary;
        }

        var (updates, notes, diagnostics) = await _registry.CheckAllOutdatedAsync(runningLocks, cancellationToken).ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();
        if (_fillReleaseDates is not null) await _fillReleaseDates(updates, cancellationToken).ConfigureAwait(false);
        summary.PendingUpdates = updates;
        summary.Notes.AddRange(notes);
        summary.FailedChecks = diagnostics
            .Where(d => !d.Succeeded)
            .Select(d => _registry.FindAdapter(d.AdapterId)?.DisplayName ?? d.AdapterId)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
        Checks.Run("updates.summary", check =>
        {
            check.Found(updates.Count);
            if (summary.FailedChecks.Count > 0) check.Partly($"No answer from {string.Join(", ", summary.FailedChecks)}.");
        });
        return summary;
    }
}
