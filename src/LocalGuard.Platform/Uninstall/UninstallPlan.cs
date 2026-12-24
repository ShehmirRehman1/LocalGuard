using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Platform.Uninstall;

/// <summary>How one app is removed when several are removed together.</summary>
/// <param name="Command">The app's own uninstaller, or null when a package manager removes it.</param>
/// <param name="ShowsWindow">The person has to follow the window of the uninstaller.</param>
/// <param name="OwnFolder">The folder that belongs to this app alone, to see whether it is open. Null when that is not certain.</param>
public sealed record UninstallStep(InstalledApplication App, RemovableApp? Entry, ProgramCommand? Command, bool ShowsWindow, string? OwnFolder)
{
    public string Name => Entry?.Name ?? App.Name;
}

public sealed record UninstallPlan(IReadOnlyList<UninstallStep> Steps, IReadOnlyList<string> NotPossible);
