using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsSoftwareInventoryProvider : ISoftwareInventoryProvider
{
    private readonly PackageAdapterRegistry _registry;
    private readonly ILocalGuardLogger _logger;

    public WindowsSoftwareInventoryProvider(PackageAdapterRegistry registry, ILocalGuardLogger logger)
    {
        _registry = registry;
        _logger = logger;
    }

    private volatile IReadOnlyList<AdapterHealthRecord> _lastAdapterDiagnostics = [];
    public IReadOnlyList<AdapterHealthRecord> LastAdapterDiagnostics => _lastAdapterDiagnostics;

    public async Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken)
    {
        var inventory = new SoftwareInventory();

        var regTask = Task.Run(CollectRegistryApps, cancellationToken);
        var adaptersTask = _registry.DiscoverAllAsync(cancellationToken);
        var wslTask = CollectWslDistrosAsync(cancellationToken);
        var aiTask = AiWorkspaceAdapter.CollectAsync(cancellationToken, _logger);

        await Task.WhenAll(regTask, adaptersTask, wslTask, aiTask).ConfigureAwait(false);

        var (apps, managers, notes, diagnostics) = await adaptersTask.ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();

        inventory.DetectedManagers = managers;
        inventory.DiscoveryNotes = notes;
        inventory.WslDistros = await wslTask.ConfigureAwait(false);
        inventory.AiWorkspace = await aiTask.ConfigureAwait(false);

        inventory.Applications.AddRange(apps);
        inventory.Applications.AddRange(await regTask.ConfigureAwait(false));
        inventory.Applications = inventory.Applications
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.Source, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return inventory;
    }

    private List<InstalledApplication> CollectRegistryApps()
    {
        var list = new List<InstalledApplication>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var roots = new (RegistryKey Root, string SubKey)[]
        {
            (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        };

        foreach (var (root, subKey) in roots)
        {
            try
            {
                using var key = root.OpenSubKey(subKey);
                if (key is null) continue;
                foreach (var childName in key.GetSubKeyNames())
                {
                    try
                    {
                        using var child = key.OpenSubKey(childName);
                        if (child is null) continue;
                        if (child.GetValue("SystemComponent") is int sc && sc == 1) continue;

                        var name = child.GetValue("DisplayName")?.ToString()?.Trim();
                        if (string.IsNullOrWhiteSpace(name)) continue;

                        var version = child.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty;
                        var publisher = child.GetValue("Publisher")?.ToString()?.Trim();
                        var installLoc = child.GetValue("InstallLocation")?.ToString()?.Trim();

                        if (seen.Add($"{name}|{version}"))
                        {
                            list.Add(new InstalledApplication
                            {
                                Name = name,
                                PackageId = childName,
                                Version = version,
                                Source = "WindowsRegistry",
                                Publisher = publisher,
                                InstallLocation = installLoc
                            });
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.Warn("WindowsRegistry", $"Error reading uninstall entry {childName}", ex);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Warn("WindowsRegistry", $"Error opening registry root {subKey}", ex);
            }
        }

        return list;
    }

    private static async Task<List<WslDistroInfo>> CollectWslDistrosAsync(CancellationToken ct)
    {
        if (!ProcessRunner.CommandExists("wsl.exe")) return [];
        var res = await ProcessRunner.RunAsync("wsl.exe", ["--list", "--verbose"], 10000, ct).ConfigureAwait(false);
        if (!res.Started || res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.StdOut)) return [];
        return WslAdapter.ParseWslVerboseOutput(res.StdOut);
    }
}
