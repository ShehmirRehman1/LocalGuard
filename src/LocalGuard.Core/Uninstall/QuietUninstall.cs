using System.Text.RegularExpressions;

namespace LocalGuard.Core.Uninstall;

/// <summary>
/// The same uninstaller without its questions, for removing several apps in one go. Only for kinds that are certain: a program
/// that does not know a switch may do anything. The kinds follow Bulk Crap Uninstaller (Apache 2.0).
/// </summary>
public static class QuietUninstall
{
    private static readonly Regex InnoSetup = new(@"^unins\d{3}\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(500));

    /// <summary>Null when it is not certain how to do that. Then the uninstaller shows its window.</summary>
    /// <param name="isNsis">Whether a file was made with the installer tool NSIS.</param>
    public static ProgramCommand? Of(RemovableApp app, ProgramCommand normal, string systemFolder, Func<string, bool> fileExists, Func<string, bool> isNsis)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(normal);
        ArgumentNullException.ThrowIfNull(fileExists);
        ArgumentNullException.ThrowIfNull(isNsis);

        // "Passive" shows a progress bar. Completely silent, Windows Installer would fail instead of asking for permission.
        if (normal.Program.Equals(Path.Combine(systemFolder, "msiexec.exe"), StringComparison.OrdinalIgnoreCase)) return With(normal, "/passive /norestart");
        if (InnoSetup.IsMatch(Path.GetFileName(normal.Program)) && fileExists(Path.ChangeExtension(normal.Program, ".dat"))) return With(normal, "/SILENT /SUPPRESSMSGBOXES /NORESTART");
        if (isNsis(normal.Program)) return With(normal, "/S");
        return ProgramCommand.Parse(app.QuietUninstallText, systemFolder, fileExists);
    }

    private static ProgramCommand With(ProgramCommand command, string switches) => command with { Arguments = $"{command.Arguments} {switches}".Trim() };
}
