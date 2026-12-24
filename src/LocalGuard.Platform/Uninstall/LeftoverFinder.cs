using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Where apps leave things behind.</summary>
internal sealed record LeftoverPlaces(IReadOnlyList<string> Settings, IReadOnlyList<string> UserPrograms, IReadOnlyList<string> SharedPrograms, IReadOnlyList<string> Shortcuts, IReadOnlyList<string> Menus)
{
    public static LeftoverPlaces ForThisPc()
    {
        static string Known(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder);
        var local = Known(Environment.SpecialFolder.LocalApplicationData);
        return new LeftoverPlaces(
            [Known(Environment.SpecialFolder.ApplicationData), local, Path.Combine(Known(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow"), Known(Environment.SpecialFolder.CommonApplicationData)],
            [Path.Combine(local, "Programs")],
            [.. new[] { Known(Environment.SpecialFolder.ProgramFiles), Known(Environment.SpecialFolder.ProgramFilesX86) }.Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)],
            [Known(Environment.SpecialFolder.StartMenu), Known(Environment.SpecialFolder.DesktopDirectory)],
            [Known(Environment.SpecialFolder.Programs)]);
    }
}

/// <summary>Looks in the usual places for things that carry the name of an app that was removed. Changes nothing.</summary>
internal sealed class LeftoverFinder(LeftoverPlaces places, IRegistryReader registry, Func<string, string?> readShortcutTarget, ILocalGuardLogger logger)
{
    private static readonly EnumerationOptions Plain = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
    private static readonly EnumerationOptions Deep = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true, RecurseSubdirectories = true, MaxRecursionDepth = 4 };

    private readonly ProgramTraces _traces = new([.. places.SharedPrograms, .. places.UserPrograms], registry);

    /// <summary>Programs that Windows or a shortcut knows and that exist right now. Taken before an uninstall, it shows afterwards which ones the uninstaller removed.</summary>
    public HashSet<string> ProgramsNow() => _traces.Programs().Concat(Shortcuts().Select(readShortcutTarget).OfType<string>()).Where(File.Exists).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <param name="app">The app that was removed.</param>
    /// <param name="stillInstalled">All other apps.</param>
    /// <param name="programsBefore">What <see cref="ProgramsNow"/> said before the uninstall, if it was asked.</param>
    public List<Leftover> Find(RemovableApp app, IEnumerable<RemovableApp> stillInstalled, IReadOnlyCollection<string>? programsBefore = null)
    {
        var names = new LeftoverNames(app, stillInstalled);
        var folders = new Dictionary<string, LeftoverKind>(StringComparer.OrdinalIgnoreCase);
        var ownFolder = names.InstallFolder is { } recorded && names.IsOwnInstallFolder(recorded) ? recorded : FolderOfVanished(names, programsBefore ?? []);
        if (ownFolder is not null && Directory.Exists(ownFolder) && !File.GetAttributes(ownFolder).HasFlag(FileAttributes.ReparsePoint)) folders[ownFolder] = LeftoverKind.ProgramFolder;
        foreach (var folder in places.SharedPrograms.Concat(places.UserPrograms).SelectMany(p => FoldersOf(names, p))) folders.TryAdd(folder, LeftoverKind.ProgramFolder);
        foreach (var folder in places.Settings.SelectMany(p => FoldersOf(names, p))) folders.TryAdd(folder, LeftoverKind.Settings);

        var makers = places.SharedPrograms.Concat(places.UserPrograms).Concat(places.Settings).SelectMany(p => Subfolders(p).Where(f => names.IsUnusedMaker(f) && HoldsOnly(f, [])));
        foreach (var folder in makers) folders.TryAdd(folder, LeftoverKind.EmptyFolder);

        var found = folders
            .Where(f => !InstallFolders.IsShared(f.Key) && !folders.Keys.Any(outer => InstallFolders.IsInside(f.Key, outer)))
            .Select(f => new Leftover(app.Name, f.Value == LeftoverKind.EmptyFolder || HoldsOnly(f.Key, []) ? LeftoverKind.EmptyFolder : f.Value, f.Key, SetAsideStore.SizeOf(f.Key), NeedsAdmin(f.Key)))
            .Where(f => !f.NeedsAdmin || ProgramFolderRules.FindProblem(f.Path, places.SharedPrograms, []) is null)
            .ToList();
        found.AddRange(DeadShortcuts(app.Name, names, ownFolder));
        found.AddRange(_traces.Find(app.Name, names, ownFolder));
        found.AddRange(SettingsKeys(app.Name, names));
        return [.. found.OrderBy(f => f.Kind).ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase)];
    }

    // Many installers do not write down their folder. A program that went with the app tells where it was.
    private string? FolderOfVanished(LeftoverNames names, IReadOnlyCollection<string> programsBefore) => places.SharedPrograms.Concat(places.UserPrograms)
        .SelectMany(place => programsBefore.Where(p => InstallFolders.IsInside(p, place) && FirewallRules.IsGone(p)).Select(p => p[(place.Length + 1)..].Split(Path.DirectorySeparatorChar)).Where(parts => parts.Length > 1).Select(parts => Path.Combine(place, parts[0])))
        .FirstOrDefault(names.IsOwnInstallFolder);

    private bool NeedsAdmin(string folder) => places.SharedPrograms.Any(p => InstallFolders.IsInside(folder, p));

    private IEnumerable<string> FoldersOf(LeftoverNames names, string place)
    {
        foreach (var folder in Subfolders(place))
        {
            if (names.IsApp(folder)) yield return folder;
            else if (names.IsMaker(Path.GetFileName(folder)))
            {
                foreach (var inner in Subfolders(folder).Where(names.IsAppOfMaker)) yield return inner;
            }
        }
    }

    private List<string> Subfolders(string place) => List(place, Plain, (p, options) => Directory.EnumerateDirectories(p, "*", options));

    private IEnumerable<string> Shortcuts() => places.Shortcuts.SelectMany(place => List(place, Deep, (p, options) => Directory.EnumerateFiles(p, "*.lnk", options)));

    // A folder in the Start menu goes as a whole when nothing in it works
    private IEnumerable<Leftover> DeadShortcuts(string appName, LeftoverNames names, string? installFolder)
    {
        var links = installFolder is null ? [] : Shortcuts()
            .Where(link => readShortcutTarget(link) is { } target && InstallFolders.IsInside(target, installFolder) && !File.Exists(target))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var menus = places.Menus.SelectMany(Subfolders).Where(f => (names.IsApp(f) || names.IsUnusedMaker(f)) && HoldsOnly(f, links)).ToList();
        return menus.Select(f => (Path: f, Kind: links.Any(l => InstallFolders.IsInside(l, f)) ? LeftoverKind.Shortcut : LeftoverKind.EmptyFolder))
            .Concat(links.Where(l => !menus.Exists(m => InstallFolders.IsInside(l, m))).Select(l => (Path: l, Kind: LeftoverKind.Shortcut)))
            .Select(f => new Leftover(appName, f.Kind, f.Path, SetAsideStore.SizeOf(f.Path), NeedsAdmin: false));
    }

    /// <summary>True when nothing but these files is in the folder, however deep. Hidden files and links count, and so does what cannot be read.</summary>
    private bool HoldsOnly(string folder, HashSet<string> files)
    {
        try
        {
            var everything = new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false, RecurseSubdirectories = true };
            return new DirectoryInfo(folder).EnumerateFileSystemInfos("*", everything).All(i => !i.Attributes.HasFlag(FileAttributes.ReparsePoint) && (i is DirectoryInfo || files.Contains(i.FullName)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.Warn("Uninstall", "A folder could not be read, so it does not count as empty", ex);
            return false;
        }
    }

    private IEnumerable<Leftover> SettingsKeys(string appName, LeftoverNames names)
    {
        const string software = "Software";
        foreach (var key in KeysOf(software))
        {
            if (names.IsApp($@"{software}\{key}")) yield return Key($@"{software}\{key}");
            else if (names.IsMaker(key))
            {
                foreach (var inner in KeysOf($@"{software}\{key}").Where(i => names.IsAppOfMaker($@"{software}\{key}\{i}"))) yield return Key($@"{software}\{key}\{inner}");
            }
        }

        Leftover Key(string path) => new(appName, LeftoverKind.RegistrySettings, path, SizeBytes: null, NeedsAdmin: false);
    }

    // A slash is allowed in a key name, but it would be read as a folder
    private IEnumerable<string> KeysOf(string path) => registry.GetSubKeyNames(RegistryArea.User, path).Where(k => !k.Contains('/'));

    private List<string> List(string place, EnumerationOptions options, Func<string, EnumerationOptions, IEnumerable<string>> read)
    {
        try
        {
            return place.Length > 0 && Directory.Exists(place) ? [.. read(place, options)] : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.Warn("Uninstall", "A folder could not be searched for leftovers", ex);
            return [];
        }
    }
}
