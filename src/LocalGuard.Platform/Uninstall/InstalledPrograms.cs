using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Reads the Windows list of installed apps with everything needed to remove one, hidden entries included.</summary>
internal static class InstalledPrograms
{
    private const string Uninstall = @"Microsoft\Windows\CurrentVersion\Uninstall";
    private static readonly (RegistryArea Area, string Path)[] Places =
    [
        (RegistryArea.Machine, $@"SOFTWARE\{Uninstall}"), (RegistryArea.Machine, $@"SOFTWARE\WOW6432Node\{Uninstall}"), (RegistryArea.User, $@"SOFTWARE\{Uninstall}")
    ];

    public static List<RemovableApp> Read(IRegistryReader registry) =>
        [.. Places.SelectMany(place => registry.GetSubKeyNames(place.Area, place.Path).Select(key => Read(registry, place.Area, $@"{place.Path}\{key}"))).OfType<RemovableApp>()];

    /// <summary>Slower, because it also asks Windows Installer for the folders that are not in the list.</summary>
    public static List<RemovableApp> ReadWithFolders(IRegistryReader registry)
    {
        var apps = Read(registry);
        var folders = AppFolders.FromWindowsInstaller(registry, apps.Where(a => a.IsForAllUsers && a.InstallFolder is null).Select(IdOf));
        return [.. apps.Select(a => a.InstallFolder is null && a.IsForAllUsers && folders.TryGetValue(IdOf(a), out var folder) ? a with { InstallFolder = folder } : a)];
    }

    /// <summary>The key name on its own, as the app list shows it.</summary>
    public static string IdOf(RemovableApp app) => app.Key[(app.Key.LastIndexOf('\\') + 1)..];

    private static RemovableApp? Read(IRegistryReader registry, RegistryArea area, string path)
    {
        string? Text(string name) => registry.GetValue(area, path, name)?.ToString()?.Trim() is { Length: > 0 } text ? text : null;
        return Text("DisplayName") is { } name
            ? new RemovableApp($@"{area}\{path}", name, Text("DisplayVersion") ?? string.Empty, Text("Publisher") ?? string.Empty, Text("InstallLocation"), Text("UninstallString"), area == RegistryArea.Machine, Text("DisplayIcon"), Text("QuietUninstallString"))
            : null;
    }
}
