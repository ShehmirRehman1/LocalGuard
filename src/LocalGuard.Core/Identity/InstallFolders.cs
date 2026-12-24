using LocalGuard.Core.Models;

namespace LocalGuard.Core.Identity;

/// <summary>
/// Finds the folder an app with an update lives in, so that LocalGuard can tell whether it is open.
/// A folder that several apps share would point at the wrong programs, so in doubt there is no answer.
/// </summary>
public static class InstallFolders
{
    private const string Cut = "…";

    public static void Apply(IEnumerable<PendingUpdateItem> updates, IReadOnlyList<InstalledApplication> apps)
    {
        ArgumentNullException.ThrowIfNull(updates);
        ArgumentNullException.ThrowIfNull(apps);
        var folders = apps
            .Where(a => a.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase))
            .Select(a => (a.Name, Folder: Clean(a.InstallLocation)))
            .Where(a => a.Folder is not null)
            .Select(a => (a.Name, Folder: a.Folder!))
            .ToList();

        foreach (var update in updates)
        {
            var own = folders.Where(a => IsSameName(a.Name, update.Name)).Select(a => a.Folder).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            update.InstallFolder = own is [var folder] && !IsShared(folder) && !folders.Exists(a => IsInside(a.Folder, folder)) ? folder : null;
        }
    }

    public static bool IsInside(string path, string folder)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(folder);
        return path.StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    // WinGet cuts long names off in its table
    private static bool IsSameName(string installed, string offered) => offered.EndsWith(Cut, StringComparison.Ordinal)
        ? offered.Length > 5 && installed.StartsWith(offered[..^Cut.Length].TrimEnd(), StringComparison.OrdinalIgnoreCase)
        : AppNames.Shown(installed).Equals(AppNames.Shown(offered.Trim()), StringComparison.OrdinalIgnoreCase);

    /// <summary>A usable form of the folder an installer wrote down, or null when it is not a full local path.</summary>
    public static string? Clean(string? folder)
    {
        var path = folder?.Trim().Trim('"').Trim();
        if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal)) return null;
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    /// <summary>True for a folder of Windows, or one that holds a common place such as a user profile.</summary>
    public static bool IsShared(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (folder.Equals(windows, StringComparison.OrdinalIgnoreCase) || (windows.Length > 0 && IsInside(folder, windows))) return true;

        // A folder that contains one of the common places, or is one, belongs to many apps
        return Path.GetPathRoot(folder) == folder || Array.Exists(Enum.GetValues<Environment.SpecialFolder>(), known =>
        {
            var place = Environment.GetFolderPath(known);
            return place.Length > 0 && (place.Equals(folder, StringComparison.OrdinalIgnoreCase) || IsInside(place, folder));
        }) || Path.GetFileName(folder).Equals("Programs", StringComparison.OrdinalIgnoreCase);
    }
}
