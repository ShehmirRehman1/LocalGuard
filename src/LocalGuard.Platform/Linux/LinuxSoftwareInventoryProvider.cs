using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Linux;

public sealed class LinuxSoftwareInventoryProvider : ISoftwareInventoryProvider
{
    private readonly PackageAdapterRegistry _registry;
    private readonly ILocalGuardLogger _logger;
    private volatile IReadOnlyList<AdapterHealthRecord> _lastAdapterDiagnostics = [];

    public LinuxSoftwareInventoryProvider(PackageAdapterRegistry registry, ILocalGuardLogger? logger = null)
    {
        _registry = registry;
        _logger = logger ?? NullLocalGuardLogger.Instance;
    }

    public IReadOnlyList<AdapterHealthRecord> LastAdapterDiagnostics => _lastAdapterDiagnostics;

    public async Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken)
    {
        var inventory = new SoftwareInventory();
        var adaptersTask = _registry.DiscoverAllAsync(cancellationToken);
        var aiTask = AiWorkspaceAdapter.CollectAsync(cancellationToken, _logger);

        await Task.WhenAll(adaptersTask, aiTask).ConfigureAwait(false);

        var (apps, managers, notes, diagnostics) = await adaptersTask.ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();

        inventory.DetectedManagers = managers;
        inventory.DiscoveryNotes = notes;
        inventory.AiWorkspace = await aiTask.ConfigureAwait(false);
        inventory.Applications.AddRange(apps);
        return inventory;
    }
}
