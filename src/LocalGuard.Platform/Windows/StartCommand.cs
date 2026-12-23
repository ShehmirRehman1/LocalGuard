using System.Text.RegularExpressions;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Finds what a command line really runs. Windows has programs whose only job is to start something else, such as cmd or rundll32.
/// They are signed by Microsoft, which says nothing about the file they are told to run.
/// </summary>
internal static partial class StartCommand
{
    private static readonly HashSet<string> Launchers = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msiexec", "conhost", "forfiles", "wmic", "installutil", "regasm", "regsvcs", "msbuild"
    };

    [GeneratedRegex(@"\.(exe|dll|scr|bat|cmd|com|sys)(?=$|[\s"",])", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex ProgramEnding();

    [GeneratedRegex(@"""(?<quoted>[^""]+)""|(?<plain>[^\s"",]+)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Words();

    [GeneratedRegex(@"\.(exe|dll|ocx|cpl|scr|bat|cmd|com|ps1|vbs|vbe|js|jse|wsf|hta|msi|sct)$", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RunnableEnding();

    /// <summary>The program at the start of a command line. A bare file name means the Windows system folder.</summary>
    public static string Program(string command, string systemFolder) => Split(command, systemFolder).Program;

    public static bool IsLauncher(string program) => Launchers.Contains(Path.GetFileNameWithoutExtension(program));

    /// <summary>
    /// Checks the signature of what is really started. Both values are null when the program is missing, or when a launcher is used
    /// and its command line does not name one local file.
    /// </summary>
    public static (bool? IsSigned, string? Publisher) Verify(string command, string systemFolder, Func<string, (bool? IsSigned, string? Publisher)> verify)
    {
        var (program, arguments) = Split(command, systemFolder);
        if (!IsLauncher(program)) return verify(program);
        if (arguments.Contains("://", StringComparison.Ordinal)) return (null, null); // the internet decides what runs
        var files = Words().Matches(arguments).Select(m => (m.Groups["quoted"].Success ? m.Groups["quoted"] : m.Groups["plain"]).Value.Trim()).Where(w => RunnableEnding().IsMatch(w)).ToList();
        return files is [var only] && !IsLauncher(only) ? verify(InSystemFolder(only, systemFolder)) : (null, null);
    }

    private static (string Program, string Arguments) Split(string command, string systemFolder)
    {
        var text = Environment.ExpandEnvironmentVariables(command.Trim());
        if (text.StartsWith('"') && text.IndexOf('"', 1) is > 1 and var quote) return (InSystemFolder(text[1..quote], systemFolder), text[(quote + 1)..]);

        // The file after a launcher also has an ending, for example "cmd /c start.bat"
        var space = text.IndexOf(' ');
        if (space > 0 && IsLauncher(text[..space])) return (InSystemFolder(Path.HasExtension(text[..space]) ? text[..space] : text[..space] + ".exe", systemFolder), text[space..]);
        if (ProgramEnding().Match(text) is { Success: true } ending)
        {
            var end = ending.Index + ending.Length;
            return (InSystemFolder(text[..end], systemFolder), text[end..]);
        }

        return (InSystemFolder(text, systemFolder), string.Empty);
    }

    private static string InSystemFolder(string file, string systemFolder)
    {
        // The form that drivers and some services use
        if (file.StartsWith(@"\??\", StringComparison.Ordinal)) file = file[4..];
        if (file.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) file = $@"{Path.GetDirectoryName(systemFolder)}\{file[@"\SystemRoot\".Length..]}";
        return file.Contains('\\', StringComparison.Ordinal) ? file : $@"{systemFolder}\{file}";
    }
}
