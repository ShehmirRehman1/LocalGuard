namespace LocalGuard.Core.Updates;

/// <summary>Exit codes of installers that mean: done, but a restart of the PC finishes it.</summary>
public static class InstallerExitCodes
{
    // Windows installers and Chocolatey: 3010 = restart needed, 1641 = restart has begun. WinGet has its own numbers for the same.
    private static readonly HashSet<int> DoneButRestartNeeded = [3010, 1641, unchecked((int)0x8A150109), unchecked((int)0x8A15010B)];

    public static bool NeedsRestart(int exitCode) => DoneButRestartNeeded.Contains(exitCode);
}
