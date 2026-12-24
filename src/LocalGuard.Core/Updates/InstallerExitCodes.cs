namespace LocalGuard.Core.Updates;

/// <summary>Exit codes of installers that mean: done, but a restart of the PC finishes it.</summary>
public static class InstallerExitCodes
{
    // Windows installers and Chocolatey: 3010 = restart needed, 1641 = restart has begun. WinGet has its own numbers for the same.
    private static readonly HashSet<int> DoneButRestartNeeded = [3010, 1641, unchecked((int)0x8A150109), unchecked((int)0x8A15010B)];

    public static bool NeedsRestart(int exitCode) => DoneButRestartNeeded.Contains(exitCode);

    /// <summary>WinGet found no newer version to install. Often another update in the same run already brought it along.</summary>
    public static bool NothingToUpdate(int exitCode) => exitCode == unchecked((int)0x8A15002B);

    private const uint NotAsAdministrator = 0x8A15007D;

    /// <summary>The app is made for one account, so WinGet refuses it when an administrator asks.</summary>
    public static bool RefusesAdministrator(int exitCode) => unchecked((uint)exitCode) is NotAsAdministrator or 0x8A150056;

    /// <summary>What a code means and what to do, or null when it is not known.</summary>
    /// <remarks>Numbers from Microsoft's list "Return codes" of winget-cli and from the list of Windows Installer errors.</remarks>
    public static string? Explain(int exitCode)
    {
        var text = unchecked((uint)exitCode) switch
        {
            0x8A150006 or 0x8A150049 or 0x8A150108 or 0x8A150115 or 1603 => "The app's installer ended with an error.",
            0x8A150008 or 0x8A15002E or 0x8A15006B => "The download failed. Check the internet connection, then try again.",
            0x8A150010 or 0x8A150113 or 1633 => "There is no version of it for this PC.",
            0x8A150011 => "The downloaded file is not the file the source promised, so it was not installed. Often the maker has just changed it. Try again in a few days.",
            0x8A15002D or 0x8A150060 => "A security check stopped the installer.",
            0x8A150030 => "The app's uninstaller ended with an error.",
            0x8A15003A or 0x8A15010F or 1625 => "A rule of your organization does not allow it.",
            0x8A150056 => "This app refuses to be installed with administrator rights.",
            NotAsAdministrator => "WinGet installs this app only without administrator rights.",
            0x8A150068 => "It is held back in WinGet itself (pinned).",
            0x8A15008E => "The new version comes with a different kind of installer. Uninstall the app first, then install it again.",
            0x8A150101 or 0x8A150103 or 0x8A150111 => "The app is open. Close it, then try again.",
            0x8A150102 or 1618 => "Another installation is running. Wait until it is done, then try again.",
            0x8A150104 or 0x8A150110 => "Something that this app needs is missing or could not be installed.",
            0x8A150105 => "There is not enough space on the drive.",
            0x8A150106 => "There is not enough free memory. Close other apps, then try again.",
            0x8A150107 => "The installer needs an internet connection.",
            0x8A15010C or 1602 => "The installation was cancelled.",
            0x8A15010D or 1638 => "Another version of this app is already installed.",
            0x8A15010E => "A newer version of this app is already installed.",
            0x8A150114 => "The installer cannot replace the old version. Uninstall the app first, then install it again.",
            _ => null
        };
        return text is null ? null : $"{text} ({(exitCode < 0 ? $"0x{exitCode:X8}" : $"code {exitCode}")})";
    }
}
