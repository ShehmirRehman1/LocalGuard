using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Finds Python versions through the place Python itself defines for this (PEP 514). The normal Windows app list can miss one,
/// because the installer marks its parts as hidden and its main entry can be gone.
/// </summary>
internal static class PythonInstallReader
{
    private const string Company = @"SOFTWARE\Python\PythonCore";
    private const string Company32 = @"SOFTWARE\WOW6432Node\Python\PythonCore";

    public static List<InstalledApplication> Read(IRegistryReader registry, Func<string, bool> fileExists)
    {
        var found = new List<InstalledApplication>();
        foreach (var (area, root) in new[] { (RegistryArea.Machine, Company), (RegistryArea.Machine, Company32), (RegistryArea.User, Company) })
        {
            foreach (var tag in registry.GetSubKeyNames(area, root))
            {
                if (registry.GetValue(area, $@"{root}\{tag}\InstallPath", string.Empty) is not string { Length: > 0 } folder) continue;
                if (!fileExists(Path.Combine(folder, "python.exe"))) continue; // an entry left behind after Python was removed

                var version = registry.GetValue(area, $@"{root}\{tag}", "Version") as string ?? tag;
                if (found.Exists(p => string.Equals(p.InstallLocation, folder, StringComparison.OrdinalIgnoreCase))) continue;
                found.Add(new InstalledApplication
                {
                    Name = $"Python {version}",
                    PackageId = $"PythonCore-{tag}",
                    Version = version,
                    Source = "WindowsRegistry",
                    Publisher = "Python Software Foundation",
                    InstallLocation = folder
                });
            }
        }

        return found;
    }

    /// <summary>Adds only the versions the normal app list does not have.</summary>
    public static void AddMissing(List<InstalledApplication> applications, IEnumerable<InstalledApplication> pythons)
    {
        foreach (var python in pythons)
        {
            var isListed = applications.Exists(a =>
                a.Name.StartsWith("Python ", StringComparison.OrdinalIgnoreCase) &&
                (a.Name.StartsWith($"{python.Name} ", StringComparison.OrdinalIgnoreCase) || a.Name.Equals(python.Name, StringComparison.OrdinalIgnoreCase)));
            if (!isListed) applications.Add(python);
        }
    }
}
