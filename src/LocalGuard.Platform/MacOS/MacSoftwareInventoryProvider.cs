using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.MacOS;

public sealed class MacSoftwareInventoryProvider : ISoftwareInventoryProvider
{
    private readonly PackageAdapterRegistry _registry;
    private readonly ILocalGuardLogger _logger;

    public MacSoftwareInventoryProvider(PackageAdapterRegistry registry, ILocalGuardLogger logger)
    {
        _registry = registry;
        _logger = logger;
    }

    private volatile IReadOnlyList<AdapterHealthRecord> _lastAdapterDiagnostics = [];
    public IReadOnlyList<AdapterHealthRecord> LastAdapterDiagnostics => _lastAdapterDiagnostics;

    public async Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken)
    {
        var inventory = new SoftwareInventory();
        var appsTask = Task.Run(CollectApplicationsFolder, cancellationToken);
        var adaptersTask = _registry.DiscoverAllAsync(cancellationToken);
        var aiTask = AiWorkspaceAdapter.CollectAsync(cancellationToken, _logger);

        await Task.WhenAll(appsTask, adaptersTask, aiTask).ConfigureAwait(false);

        var (apps, managers, notes, diagnostics) = await adaptersTask.ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();

        inventory.DetectedManagers = managers;
        inventory.DiscoveryNotes = notes;
        inventory.AiWorkspace = await aiTask.ConfigureAwait(false);
        inventory.Applications.AddRange(apps);
        inventory.Applications.AddRange(await appsTask.ConfigureAwait(false));
        return inventory;
    }

    private List<InstalledApplication> CollectApplicationsFolder()
    {
        var list = new List<InstalledApplication>();
        if (!Directory.Exists("/Applications")) return list;
        try
        {
            foreach (var dir in Directory.EnumerateDirectories("/Applications", "*.app"))
            {
                list.Add(new InstalledApplication
                {
                    Name = Path.GetFileNameWithoutExtension(dir),
                    PackageId = Path.GetFileName(dir),
                    Source = "macOSApplications",
                    InstallLocation = dir
                });
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("macOSApplications", "Failed enumerating /Applications", ex);
        }
        return list;
    }
}
