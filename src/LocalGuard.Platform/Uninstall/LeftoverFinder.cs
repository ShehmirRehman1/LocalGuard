using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Security;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Where apps leave things behind.</summary>
internal sealed record LeftoverPlaces(IReadOnlyList<string> Settings, IReadOnlyList<string> UserPrograms, IReadOnlyList<string> SharedPrograms, IReadOnlyList<string> Shortcuts)
{
    public static LeftoverPlaces ForThisPc()
    {
        static string Known(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder);
        var local = Known(Environment.SpecialFolder.LocalApplicationData);
        return new LeftoverPlaces(
            [Known(Environment.SpecialFolder.ApplicationData), local, Path.Combine(Known(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow"), Known(Environment.SpecialFolder.CommonApplicationData)],
            [Path.Combine(local, "Programs")],
            [.. new[] { Known(Environment.SpecialFolder.ProgramFiles), Known(Environment.SpecialFolder.ProgramFilesX86) }.Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)],
            [Known(Environment.SpecialFolder.StartMenu), Known(Environment.SpecialFolder.DesktopDirectory)]);
    }
}

/// <summary>Looks in the usual places for things that carry the name of an app that was removed. Changes nothing.</summary>
internal sealed class LeftoverFinder(LeftoverPlaces places, IRegistryReader registry, Func<string, string?> readShortcutTarget, ILocalGuardLogger logger)
{
    private static readonly EnumerationOptions Plain = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
    private static readonly EnumerationOptions Deep = new() { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true, RecurseSubdirectories = true, MaxRecursionDepth = 4 };

    public List<Leftover> Find(RemovableApp app, IEnumerable<RemovableApp> stillInstalled)
    {
        var names = new LeftoverNames(app, stillInstalled);
        var folders = new Dictionary<string, LeftoverKind>(StringComparer.OrdinalIgnoreCase);
        var ownFolder = names.InstallFolder is { } recorded && names.IsOwnInstallFolder(recorded) ? recorded : null;
        if (ownFolder is not null && Directory.Exists(ownFolder) && !File.GetAttributes(ownFolder).HasFlag(FileAttributes.ReparsePoint)) folders[ownFolder] = LeftoverKind.ProgramFolder;
        foreach (var folder in places.SharedPrograms.Concat(places.UserPrograms).SelectMany(p => FoldersOf(names, p))) folders.TryAdd(folder, LeftoverKind.ProgramFolder);
        foreach (var folder in places.Settings.SelectMany(p => FoldersOf(names, p))) folders.TryAdd(folder, LeftoverKind.Settings);

        var found = folders
            .Where(f => !InstallFolders.IsShared(f.Key) && !folders.Keys.Any(outer => InstallFolders.IsInside(f.Key, outer)))
            .Select(f => new Leftover(app.Name, f.Value, f.Key, SetAsideStore.SizeOf(f.Key), NeedsAdmin(f.Key)))
            .Where(f => !f.NeedsAdmin || ProgramFolderRules.FindProblem(f.Path, places.SharedPrograms, []) is null)
            .ToList();
        if (ownFolder is not null) found.AddRange(DeadShortcuts(app.Name, ownFolder));
        found.AddRange(SettingsKeys(app.Name, names));
        return [.. found.OrderBy(f => f.Kind).ThenBy(f => f.Path, StringComparer.OrdinalIgnoreCase)];
    }

    private bool NeedsAdmin(string folder) => places.SharedPrograms.Any(p => InstallFolders.IsInside(folder, p));

    private IEnumerable<string> FoldersOf(LeftoverNames names, string place)
    {
        foreach (var folder in List(place, Plain, (p, options) => Directory.EnumerateDirectories(p, "*", options)))
        {
            if (names.IsApp(folder)) yield return folder;
            else if (names.IsMaker(Path.GetFileName(folder)))
            {
                foreach (var inner in List(folder, Plain, (p, options) => Directory.EnumerateDirectories(p, "*", options)).Where(names.IsAppOfMaker)) yield return inner;
            }
        }
    }

    private IEnumerable<Leftover> DeadShortcuts(string appName, string installFolder) => places.Shortcuts
        .SelectMany(place => List(place, Deep, (p, options) => Directory.EnumerateFiles(p, "*.lnk", options)))
        .Where(link => readShortcutTarget(link) is { } target && InstallFolders.IsInside(target, installFolder) && (!File.Exists(target)))
        .Select(link => new Leftover(appName, LeftoverKind.Shortcut, link, SetAsideStore.SizeOf(link), NeedsAdmin: false));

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
