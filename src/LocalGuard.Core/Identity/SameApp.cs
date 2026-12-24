using LocalGuard.Core.Models;

namespace LocalGuard.Core.Identity;

/// <summary>
/// An app that WinGet looks after is also in the list of Windows or of the Store. WinGet says exactly which entry it is,
/// so no names are compared. The entry stays in the scan, because it is needed to uninstall and to find old copies.
/// </summary>
public static class SameApp
{
    private static readonly string[] Lists = ["WindowsRegistry", "MicrosoftStore"];

    /// <summary>Gives the app the maker and the folder that only its entry knows.</summary>
    public static void Connect(IReadOnlyList<InstalledApplication> apps)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var owners = Owners(apps);
        foreach (var entry in apps)
        {
            if (OwnerOf(entry, owners) is not { } owner) continue;
            owner.Publisher ??= entry.Publisher;
            owner.InstallLocation ??= entry.InstallLocation;
        }
    }

    /// <summary>The apps without the entries that belong to another app of the list.</summary>
    public static List<InstalledApplication> Once(IReadOnlyList<InstalledApplication> apps)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var owners = Owners(apps);
        return [.. apps.Where(a => OwnerOf(a, owners) is null)];
    }

    /// <summary>The app that this entry belongs to, or the entry itself.</summary>
    public static InstalledApplication Of(InstalledApplication app, IReadOnlyList<InstalledApplication> apps)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(apps);
        return OwnerOf(app, Owners(apps)) ?? app;
    }

    private static Dictionary<string, InstalledApplication> Owners(IReadOnlyList<InstalledApplication> apps)
    {
        var owners = new Dictionary<string, InstalledApplication>(StringComparer.OrdinalIgnoreCase);
        foreach (var app in apps)
        {
            foreach (var entry in app.WindowsEntries) owners.TryAdd(entry, app);
        }

        return owners;
    }

    private static InstalledApplication? OwnerOf(InstalledApplication entry, Dictionary<string, InstalledApplication> owners) =>
        entry.PackageId is not null && Lists.Contains(entry.Source, StringComparer.OrdinalIgnoreCase) ? owners.GetValueOrDefault(entry.PackageId) : null;
}
