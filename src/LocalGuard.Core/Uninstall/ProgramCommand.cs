using System.Text.RegularExpressions;

namespace LocalGuard.Core.Uninstall;

/// <summary>One program with its arguments. It is started directly, never through a command prompt.</summary>
public sealed record ProgramCommand(string Program, string Arguments)
{
    private static readonly Regex MsiProduct = new(@"^""?(?:[^""]*\\)?msiexec(?:\.exe)?""?\s.*/[IX]\s*""?(?<id>\{[0-9A-F-]{36}\})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, TimeSpan.FromMilliseconds(500));

    // Programs that run whatever text they are given. What they would do cannot be shown to anyone.
    private static readonly string[] Interpreters =
    [
        "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "explorer", "bash", "wsl", "conhost", "forfiles", "msiexec"
    ];

    /// <summary>
    /// Reads the command an installer left in the Windows list of apps. Returns null when it is not a plain local program.
    /// The rules follow Bulk Crap Uninstaller (Apache 2.0). People see the maker's own window, see <see cref="QuietUninstall"/> for the other way.
    /// </summary>
    public static ProgramCommand? Parse(string? text, string systemFolder, Func<string, bool> fileExists)
    {
        ArgumentNullException.ThrowIfNull(systemFolder);
        ArgumentNullException.ThrowIfNull(fileExists);
        var command = Environment.ExpandEnvironmentVariables(text ?? string.Empty).Trim();
        if (command.Length == 0 || command.Exists(char.IsControl)) return null;

        // Many MSI apps register "/I", which offers to repair. "/X" is the real uninstall.
        if (MsiProduct.Match(command) is { Success: true } msi) return new ProgramCommand(Path.Combine(systemFolder, "msiexec.exe"), $"/X{msi.Groups["id"].Value}");

        if (Split(command, fileExists) is not { } parts) return null;
        var isPlainProgram = Path.IsPathFullyQualified(parts.Program) && !parts.Program.StartsWith(@"\\", StringComparison.Ordinal) &&
            Path.GetExtension(parts.Program).Equals(".exe", StringComparison.OrdinalIgnoreCase) &&
            !Interpreters.Contains(Path.GetFileNameWithoutExtension(parts.Program), StringComparer.OrdinalIgnoreCase);
        return isPlainProgram && fileExists(parts.Program) ? parts : null;
    }

    private static ProgramCommand? Split(string command, Func<string, bool> fileExists)
    {
        if (command[0] == '"')
        {
            var end = command.IndexOf('"', 1);
            return end < 2 ? null : new ProgramCommand(command[1..end].Trim(), command[(end + 1)..].Trim());
        }

        // Without quotes a path with spaces has no clear end, so only a file that is really there counts
        for (var end = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase); end >= 0; end = command.IndexOf(".exe", end + 4, StringComparison.OrdinalIgnoreCase))
        {
            var program = command[..(end + 4)];
            if ((end + 4 == command.Length || command[end + 4] == ' ') && fileExists(program)) return new ProgramCommand(program, command[(end + 4)..].Trim());
        }

        return null;
    }
}

file static class TextRules
{
    public static bool Exists(this string text, Predicate<char> test) => Array.Exists(text.ToCharArray(), test);
}
