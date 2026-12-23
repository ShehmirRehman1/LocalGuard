using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace LocalGuard.Broker;

/// <summary>
/// Finds winget.exe only inside Program Files\WindowsApps, which standard users cannot modify. The per-user alias under
/// %LOCALAPPDATA% is never used: any program running as the user could replace it and gain administrator rights.
/// </summary>
internal static partial class TrustedWingetLocator
{
    private const string RegisteredPackagesKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

    // Full MSIX package name ending in Microsoft's publisher ID
    [GeneratedRegex(@"^Microsoft\.DesktopAppInstaller_(?<version>\d+(?:\.\d+){1,3})_(?:x64|x86|arm64|arm)__8wekyb3d8bbwe\z", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 500)]
    private static partial Regex PackageNameRegex();

    public static string? Find()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var windowsApps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
        using var key = Registry.LocalMachine.OpenSubKey(RegisteredPackagesKey);
        return FindIn(windowsApps, key?.GetSubKeyNames() ?? []);
    }

    /// <param name="windowsAppsDir">The protected package folder.</param>
    /// <param name="registeredNames">Package names from the machine registry, used when the folder cannot be listed.</param>
    /// <param name="listFolders">Folder listing, replaceable in tests.</param>
    internal static string? FindIn(string windowsAppsDir, IEnumerable<string> registeredNames, Func<string, string[]>? listFolders = null)
    {
        string[] listed;
        try
        {
            listed = (listFolders ?? Directory.GetDirectories)(windowsAppsDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Quiet: some PCs deny this list even to administrators. The registered names below still work
            listed = []; // Some systems deny listing even to administrators; the registered names below still work
        }

        return listed.Select(d => Path.GetFileName(d))
            .Concat(registeredNames)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(name => (Name: name, Match: PackageNameRegex().Match(name)))
            .Where(p => p.Match.Success)
            .OrderByDescending(p => Version.Parse(p.Match.Groups["version"].Value))
            .Select(p => Path.Combine(windowsAppsDir, p.Name, "winget.exe"))
            .FirstOrDefault(File.Exists);
    }
}
