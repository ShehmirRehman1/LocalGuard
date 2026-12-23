using LocalGuard.Core.Identity;
using LocalGuard.Core.Security;

namespace LocalGuard.Platform.Windows;

/// <summary>Finds where an app is installed when its installer did not write the folder down.</summary>
internal static class AppFolders
{
    // Every file or setting that Windows Installer placed for all accounts, with the apps it belongs to
    private const string PlacedFiles = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Components";

    /// <param name="keys">Names of entries in the Windows list. Windows Installer uses a code in braces.</param>
    public static Dictionary<string, string> FromWindowsInstaller(IRegistryReader registry, IEnumerable<string> keys)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(keys);
        var wanted = keys.Where(k => k.StartsWith('{') && Guid.TryParseExact(k, "B", out _)).Distinct(StringComparer.OrdinalIgnoreCase)
            .ToDictionary(Pack, k => (Key: k, Programs: new List<string>()), StringComparer.OrdinalIgnoreCase);
        if (wanted.Count == 0) return [];

        // There can be 50,000 of them, so each one is opened only once unless it belongs to a wanted app
        foreach (var part in registry.GetSubKeyNames(RegistryArea.Machine, PlacedFiles))
        {
            var path = $@"{PlacedFiles}\{part}";
            foreach (var app in registry.GetValueNames(RegistryArea.Machine, path).Where(wanted.ContainsKey))
            {
                if (registry.GetValue(RegistryArea.Machine, path, app) is string file && file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) wanted[app].Programs.Add(PlainPath(file));
            }
        }

        return wanted.Values.Select(a => (a.Key, Folder: CommonFolder(a.Programs))).Where(a => a.Folder is not null).ToDictionary(a => a.Key, a => a.Folder!, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>The folder of the program whose icon the app list shows, or null when it can belong to something else.</summary>
    public static string? FromIcon(string? icon) =>
        ProgramFolderRules.PathIn(icon) is { } program && program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? CommonFolder([program]) : null;

    private static string? CommonFolder(IEnumerable<string> programs)
    {
        var folders = programs.Select(Path.GetDirectoryName).OfType<string>().Where(f => InstallFolders.Clean(f) == f && !IsForInstallers(f)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (folders.Count == 0) return null;
        var common = folders[0];
        while (common is not null && !folders.TrueForAll(f => f.Equals(common, StringComparison.OrdinalIgnoreCase) || InstallFolders.IsInside(f, common))) common = Path.GetDirectoryName(common);
        return common is null || InstallFolders.IsShared(common) ? null : common;
    }

    private static bool IsForInstallers(string folder)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return folder.Equals(windows, StringComparison.OrdinalIgnoreCase) || InstallFolders.IsInside(folder, windows) || folder.Contains(@"\Package Cache\", StringComparison.OrdinalIgnoreCase);
    }

    // "C?\..." marks a file that several apps share
    private static string PlainPath(string file) => file.Length > 2 && file[1] == '?' ? $"{file[0]}:{file[2..]}" : file;

    // Windows Installer writes each part of the code backwards, and the last two parts in pairs
    private static string Pack(string code)
    {
        var plain = code.Trim('{', '}').Replace("-", string.Empty, StringComparison.Ordinal);
        int[] lengths = [8, 4, 4, 2, 2, 2, 2, 2, 2, 2, 2];
        var start = 0;
        return string.Concat(lengths.Select(length =>
        {
            var part = plain.Substring(start, length).ToCharArray();
            start += length;
            Array.Reverse(part);
            return new string(part);
        }));
    }
}
