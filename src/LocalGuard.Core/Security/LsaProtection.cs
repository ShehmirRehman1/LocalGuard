namespace LocalGuard.Core.Security;

/// <summary>Protection of the Windows program that holds sign-in secrets.</summary>
public static class LsaProtection
{
    private const int FirstBuildWithoutFirmwareLock = 22621; // Windows 11 22H2

    /// <summary>1 is also stored in the firmware, 2 only in Windows. Older versions of Windows ignore 2.</summary>
    public static int ValueFor(int windowsBuild) => windowsBuild >= FirstBuildWithoutFirmwareLock ? 2 : 1;

    public static string UndoNote(int windowsBuild) => windowsBuild >= FirstBuildWithoutFirmwareLock
        ? "Reversible in Windows Security > Device security > Core isolation. A change takes effect after a restart."
        : "Hard to undo: this version of Windows also stores it in the PC's firmware, and only a special tool from Microsoft removes it there.";
}
