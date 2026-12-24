using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

/// <summary>The kinds of updates a person tells apart. The Updates page has one row for each, and the reports send people there.</summary>
/// <param name="Name">The row on the page.</param>
/// <param name="Key">The last part of the page's path.</param>
public sealed record UpdateGroup(string Name, string Key)
{
    public static readonly UpdateGroup Apps = new(TabNames.Apps, "apps");
    public static readonly UpdateGroup Store = new(TabNames.Store, "store");
    public static readonly UpdateGroup Windows = new(TabNames.Windows, "windows");
    public static readonly UpdateGroup Drivers = new(TabNames.DriverUpdates, "drivers");
    public static readonly UpdateGroup Developers = new(TabNames.Developers, "developers");

    public static IReadOnlyList<UpdateGroup> All { get; } = [Apps, Store, Windows, Drivers, Developers];

    public static UpdateGroup Of(PendingUpdateItem update)
    {
        ArgumentNullException.ThrowIfNull(update);
        return Of(update.Source);
    }

    public static UpdateGroup Of(string source)
    {
        return UpdatePlanner.NormalizeSourcePrefix(source).ToUpperInvariant() switch
        {
            "WINGET" or "CHOCOLATEY" or "SCOOP" or "HOMEBREW" or "FLATPAK" or "SNAP" or "WINDOWSREGISTRY" => Apps,
            "MICROSOFTSTORE" => Store,
            "WINDOWSUPDATE" or "MACOSSOFTWAREUPDATE" or "APT" or "DNF" or "PACMAN" or "WSL" => Windows,
            "WINDOWSDRIVER" => Drivers,
            _ => Developers
        };
    }
}
