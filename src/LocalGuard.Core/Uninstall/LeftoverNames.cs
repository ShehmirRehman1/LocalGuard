using LocalGuard.Core.Identity;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Uninstall;

/// <summary>
/// Decides whether a folder or registry key belongs to an app that was removed.
/// Bulk Crap Uninstaller (Apache 2.0) also scores similar names. Here only the same name counts, because a wrong guess costs someone their data.
/// </summary>
public sealed class LeftoverNames
{
    private const int ShortestName = 3;

    /// <summary>Folders and keys that belong to Windows or to many apps. The list started from the one in Bulk Crap Uninstaller.</summary>
    private static readonly HashSet<string> NeverAnApp = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Microsoft Games", "Temp", "Programs", "Common", "Common Files", "Clients", "Downloads", "Desktop", "Documents", "Internet Explorer",
        "Windows", "Windows NT", "Windows Photo Viewer", "Windows Mail", "Windows Defender", "Windows Media Player", "Windows Security", "Uninstall Information",
        "Reference Assemblies", "InstallShield Installation Information", "Installer", "WinSxS", "WindowsApps", "ModifiableWindowsApps", "WindowsPowerShell",
        "DirectX", "DirectXRedist", "Packages", "Package Cache", "Local", "LocalLow", "Roaming", "Start Menu", "Startup", "VirtualStore", "Classes", "Policies",
        "Wow6432Node", "RegisteredApplications", "LocalGuard", "LocalGuard Removed", "Users", "Public", "Default", "ProgramData", "Program Files", "Program Files (x86)"
    };

    // Names of program folders that say nothing about the app in them
    private static readonly HashSet<string> SaysNothing = new(StringComparer.Ordinal) { "app", "apps", "bin", "client", "program", "current", "application", "install", "x64", "x86", "tool", "tools", "data", "win", "main" };

    private readonly string _name;
    private readonly string _shortName;
    private readonly string _maker;
    private readonly string? _folder;
    private readonly List<OtherApp> _others;

    private sealed record OtherApp(string Name, string ShortName, string Maker, string? Folder);

    public LeftoverNames(RemovableApp app, IEnumerable<RemovableApp> stillInstalled)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(stillInstalled);
        (_name, _shortName, _maker, var folder) = Read(app);
        InstallFolder = folder;
        var folderName = AppNameKey.Of(Path.GetFileName(folder));
        _folder = folderName.Length >= ShortestName && !SaysNothing.Contains(folderName) && _name.Contains(folderName, StringComparison.Ordinal) ? folderName : null;
        _others = [.. stillInstalled.Select(Read)];
    }

    /// <summary>Where the app was, cleaned up, or null when it did not say or it cannot be true.</summary>
    public string? InstallFolder { get; }

    public static bool IsProtected(string folderName) =>
        NeverAnApp.Contains(folderName) || folderName.StartsWith("Windows ", StringComparison.OrdinalIgnoreCase) || folderName.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase);

    /// <summary>True for a folder of the app's maker, in which the app's own folder may be.</summary>
    public bool IsMaker(string folderName) => _maker.Length >= 2 && !IsProtected(folderName) && AppNameKey.OfMaker(folderName) == _maker;

    /// <summary>True for the maker's folder when no other app of that maker is installed.</summary>
    public bool IsUnusedMaker(string path) => IsMaker(Path.GetFileName(path)) && !_others.Exists(o => o.Maker == _maker) && !IsUsedByOthers(path);

    /// <summary>True when a folder with this name directly in a shared place can only be this app's.</summary>
    public bool IsApp(string path) => Fits(path, isInMakerFolder: false);

    /// <summary>True when a folder with this name in the maker's folder is this app's.</summary>
    public bool IsAppOfMaker(string path) => Fits(path, isInMakerFolder: true);

    /// <summary>The recorded install folder counts only when its name has something to do with the app, because installers write nonsense there too.</summary>
    public bool IsOwnInstallFolder(string path)
    {
        var parts = path.Split(Path.DirectorySeparatorChar);
        var name = AppNameKey.Of(parts[^1]);
        return parts.Length >= 3 && !IsProtected(parts[^1]) && !IsUsedByOthers(path) && !_others.Exists(o => o.Name == name && o.Name != _name) &&
            (Relates(name) || (parts.Length >= 4 && Relates(AppNameKey.Of(parts[^2])) && !IsProtected(parts[^2])));
    }

    private bool Relates(string folder) => folder.Length >= ShortestName && !SaysNothing.Contains(folder) && (_name.Contains(folder, StringComparison.Ordinal) || folder.Contains(_name, StringComparison.Ordinal));

    private bool Fits(string path, bool isInMakerFolder)
    {
        var name = Path.GetFileName(path);
        var clean = UncoveredApps.CleanName(name);
        var key = AppNameKey.Of(isInMakerFolder ? WithoutNumber(clean) : clean);
        if (key.Length < ShortestName || IsProtected(name)) return false;
        var isSame = key == _name || key == _folder || (isInMakerFolder && key == _shortName);
        return isSame && !IsNameUsedByOthers(key, isInMakerFolder) && !IsUsedByOthers(path);
    }

    /// <summary>"Paint 2" is "Paint". Apps number their settings that way, and the number is often older than the app.</summary>
    private static string WithoutNumber(string name)
    {
        var end = name.TrimEnd("0123456789".ToCharArray());
        return end.Length < name.Length && end.EndsWith(' ') ? end.TrimEnd() : name;
    }

    // "Example" stays when "Example Studio" is still there, and so does the folder of a maker with another app
    private bool IsNameUsedByOthers(string key, bool isInMakerFolder) => _others.Exists(o =>
        o.Name.StartsWith(key, StringComparison.Ordinal) || (!isInMakerFolder && o.Maker == key) || (isInMakerFolder && o.Maker == _maker && o.ShortName.StartsWith(key, StringComparison.Ordinal)));

    private bool IsUsedByOthers(string path) => _others.Exists(o => o.Folder is { } used &&
        (used.Equals(path, StringComparison.OrdinalIgnoreCase) || InstallFolders.IsInside(used, path) || InstallFolders.IsInside(path, used)));

    private static OtherApp Read(RemovableApp app)
    {
        var name = AppNameKey.Of(UncoveredApps.CleanName(app.Name));
        var maker = AppNameKey.OfMaker(app.Publisher);
        var shortName = maker.Length >= 2 && name.Length >= maker.Length + ShortestName && name.StartsWith(maker, StringComparison.Ordinal) ? name[maker.Length..] : name;
        return new OtherApp(name, shortName, maker, InstallFolders.Clean(app.InstallFolder));
    }
}
