namespace LocalGuard.Core.Updates;

/// <summary>
/// The kinds of installer WinGet knows. An old version has to come from the same kind as the installed one:
/// another kind does not replace the app, it installs a second copy next to it.
/// </summary>
public static class WinGetInstallerTypes
{
    private static readonly string[] Programs = ["exe", "nullsoft", "inno", "burn"];
    private static readonly string[] WindowsInstaller = ["wix", "msi"];
    private static readonly string[] Portable = ["portable"];

    public static bool IsKnown(string? type) => type is not null && (Programs.Contains(type) || WindowsInstaller.Contains(type) || Portable.Contains(type));

    /// <summary>The kinds that replace an app with this uninstall command. Empty when that is not clear.</summary>
    public static IReadOnlyList<string> ThatReplace(string? uninstallCommand)
    {
        if (string.IsNullOrWhiteSpace(uninstallCommand)) return [];
        if (uninstallCommand.TrimStart(' ', '"').StartsWith("winget", StringComparison.OrdinalIgnoreCase)) return Portable;
        return uninstallCommand.Contains("msiexec", StringComparison.OrdinalIgnoreCase) ? WindowsInstaller : Programs;
    }
}
