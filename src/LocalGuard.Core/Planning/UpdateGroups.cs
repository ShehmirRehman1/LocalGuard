using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

/// <summary>Where updates come from. The Updates page has one row for each source that this PC has, and the reports send people there.</summary>
/// <param name="Name">The row on the page.</param>
/// <param name="Key">The last part of the page's path.</param>
public sealed record UpdateGroup(string Name, string Key)
{
    /// <summary>Windows and everything that belongs to it, however it is asked.</summary>
    public static readonly UpdateGroup Windows = new(TabNames.Windows, "windows");
    public static readonly UpdateGroup Drivers = new(TabNames.DriverUpdates, "drivers");

    /// <summary>The list with these updates. Every list has the same button.</summary>
    public GuidePlace Place => new(ScreenNames.Updates, Name, AppGuide.Get("UpdateThis")) { Page = $"updates/{Key}" };

    public static UpdateGroup Of(PendingUpdateItem update)
    {
        ArgumentNullException.ThrowIfNull(update);
        return Of(update.Source);
    }

    public static UpdateGroup Of(string source)
    {
        var name = UpdatePlanner.NormalizeSourcePrefix(source);
        return name.ToUpperInvariant() switch
        {
            "WINDOWSUPDATE" or "MACOSSOFTWAREUPDATE" or "APT" or "DNF" or "PACMAN" or "WSL" => Windows,
            "WINDOWSDRIVER" => Drivers,
            _ => new UpdateGroup(SourceNames.Title(name), name.ToLowerInvariant())
        };
    }
}
