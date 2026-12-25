using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Planning;

/// <summary>Where updates come from. The Updates page has one group for each source that this PC has.</summary>
/// <param name="Name">The heading of the group.</param>
public sealed record UpdateGroup(string Name)
{
    /// <summary>Windows and everything that belongs to it, however it is asked.</summary>
    public static readonly UpdateGroup Windows = new("Windows");
    public static readonly UpdateGroup Drivers = new("Drivers");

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
            _ => new UpdateGroup(SourceNames.Title(name))
        };
    }
}
