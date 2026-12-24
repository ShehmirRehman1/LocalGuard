namespace LocalGuard.Core.Uninstall;

/// <summary>An entry of the Windows list of installed apps, with what is needed to remove it.</summary>
public sealed record RemovableApp(string Key, string Name, string Version, string Publisher, string? InstallFolder, string? UninstallText, bool IsForAllUsers, string? IconFile = null, string? QuietUninstallText = null);

public enum UninstallOutcome
{
    Removed = 0,

    /// <summary>The uninstaller ended, but the app is still in the Windows list.</summary>
    StillInstalled = 1,
    Cancelled = 2,
    CouldNotStart = 3,

    /// <summary>The uninstaller was still open when LocalGuard stopped waiting.</summary>
    StillRunning = 4
}

public sealed record UninstallResult(UninstallOutcome Outcome, string Message);

public enum LeftoverKind
{
    /// <summary>The folder the program was installed in.</summary>
    ProgramFolder = 0,

    /// <summary>A folder with the app's settings and data.</summary>
    Settings = 1,

    /// <summary>A shortcut to a program that is gone.</summary>
    Shortcut = 2,

    /// <summary>The app's own key in the part of the registry that belongs to this user.</summary>
    RegistrySettings = 3
}

/// <summary>Something an uninstalled app left behind.</summary>
public sealed record Leftover(string AppName, LeftoverKind Kind, string Path, long? SizeBytes, bool NeedsAdmin)
{
    /// <summary>Settings can hold saved games, accounts or documents, so the person decides about them.</summary>
    public bool IsSafeToSuggest => Kind is LeftoverKind.ProgramFolder or LeftoverKind.Shortcut;
}

/// <summary>What is written next to something that was set aside, so that it can be put back even without LocalGuard's database.</summary>
public sealed class SetAsideInfo
{
    public string AppName { get; set; } = string.Empty;
    public LeftoverKind Kind { get; set; }
    public string OriginalPath { get; set; } = string.Empty;
    public DateTimeOffset SetAsideUtc { get; set; }
    public long? SizeBytes { get; set; }
}

public sealed record SetAsideItem(string Id, SetAsideInfo Info, bool NeedsAdmin);
