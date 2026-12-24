using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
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

        var regTask = Task.Run(() => Checks.Run("software.windows-list", new List<InstalledApplication>(), CollectRegistryApps), cancellationToken);
        var adaptersTask = _registry.DiscoverAllAsync(cancellationToken);
        var wslTask = Checks.RunAsync("software.wsl", new List<WslDistroInfo>(), check => CollectWslDistrosAsync(check, cancellationToken));
        var aiTask = Checks.RunAsync("software.ai-tools", new AiWorkspaceInfo(), _ => AiWorkspaceAdapter.CollectAsync(cancellationToken, _logger));

        await Task.WhenAll(regTask, adaptersTask, wslTask, aiTask).ConfigureAwait(false);

        var (apps, managers, diagnostics) = await adaptersTask.ConfigureAwait(false);
        _lastAdapterDiagnostics = diagnostics.ToArray();

        inventory.DetectedManagers = managers;
        inventory.WslDistros = await wslTask.ConfigureAwait(false);
        inventory.AiWorkspace = await aiTask.ConfigureAwait(false);

        inventory.Applications.AddRange(apps);
        inventory.Applications.AddRange(await regTask.ConfigureAwait(false));
        Checks.Run("software.python", check =>
        {
            var pythons = PythonInstallReader.Read(new WindowsRegistryReader(_logger), File.Exists);
            check.Found(pythons.Count);
            PythonInstallReader.AddMissing(inventory.Applications, pythons);
        });
        inventory.Applications = inventory.Applications
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(a => a.Source, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return inventory;
    }

    private List<InstalledApplication> CollectRegistryApps(CheckScope check)
    {
        var list = new List<InstalledApplication>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hidden = 0;
        var withoutFolder = new List<(InstalledApplication App, string? Icon)>();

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
                        var name = child.GetValue("DisplayName")?.ToString()?.Trim();
                        if (string.IsNullOrWhiteSpace(name)) continue;
                        if (child.GetValue("SystemComponent") is 1)
                        {
                            hidden++;
                            continue;
                        }

                        var version = child.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty;
                        var publisher = child.GetValue("Publisher")?.ToString()?.Trim();
                        var installLoc = child.GetValue("InstallLocation")?.ToString()?.Trim();

                        if (seen.Add($"{name}|{version}"))
                        {
                            var app = new InstalledApplication
                            {
                                Name = name,
                                PackageId = childName,
                                Version = version,
                                Source = "WindowsRegistry",
                                Publisher = publisher,
                                InstallLocation = installLoc
                            };
                            list.Add(app);
                            if (string.IsNullOrEmpty(installLoc)) withoutFolder.Add((app, child.GetValue("DisplayIcon")?.ToString()));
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

        var folders = AppFolders.FromWindowsInstaller(new WindowsRegistryReader(_logger), withoutFolder.Select(a => a.App.PackageId!));
        foreach (var (app, icon) in withoutFolder) app.InstallLocation = folders.GetValueOrDefault(app.PackageId!) ?? AppFolders.FromIcon(icon);

        check.Found(list.Count);
        if (hidden > 0) check.Limit($"{hidden} entries that an installer marked as hidden parts of another app are counted but not listed.");
        return list;
    }

    private static async Task<List<WslDistroInfo>> CollectWslDistrosAsync(CheckScope check, CancellationToken ct)
    {
        if (!ProcessRunner.CommandExists("wsl.exe"))
        {
            check.NotApplicable("Linux inside Windows is not installed.");
            return [];
        }

        var res = await ProcessRunner.RunAsync("wsl.exe", ["--list", "--verbose"], 60_000, ct).ConfigureAwait(false);
        var distros = res is { Started: true, ExitCode: 0 } ? WslAdapter.ParseWslVerboseOutput(res.StdOut) : [];
        check.Found(distros.Count);
        // WSL answers with an error when it is there but holds no Linux, so only a missing answer is a gap
        if (!res.Started || res.TimedOut) check.CouldNotCheck($"WSL did not answer ({ProcessRunner.Describe(res)}).");
        else if (res.ExitCode != 0) check.NotApplicable("WSL is there, but no Linux is installed in it.");
        return distros;
    }
}
