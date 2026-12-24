using System.Text.RegularExpressions;
using LocalGuard.Core.Identity;

namespace LocalGuard.Core.Security;

/// <summary>
/// Which firewall rules may be turned off: after an uninstall only one that lets a program through that is gone, by hand also others.
/// A rule that blocks something and the rules of Windows are never touched. The helper checks this itself.
/// </summary>
public static partial class FirewallRules
{
    /// <summary>Where Windows keeps its own list of rules. Rules set by a company are kept elsewhere.</summary>
    public const string KeyPath = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    private const int LongestId = 400;

    // Installers get a plain id. The question "Allow access?" of Windows adds the program. Windows reads * ? [ ] and ` as wildcards.
    [GeneratedRegex(@"^(?:\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}|(?:TCP|UDP) Query User\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}[A-Z]:\\[^*?\[\]`""<>|\p{C}]+)\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex RuleIdRegex();

    public static bool IsRuleId(string? id) => id is { Length: > 0 and <= LongestId } && RuleIdRegex().IsMatch(id);

    /// <summary>Returns why the rule stays as it is, or null when it may be turned off.</summary>
    public static string? FindProblem(string? id, string? text, Func<string, bool> isGone)
    {
        ArgumentNullException.ThrowIfNull(isGone);
        if (!IsRuleId(id)) return "This is not a kind of firewall rule that LocalGuard changes.";
        if (text is null) return "The firewall rule is no longer there.";
        if (Field(text, "Action") != "Allow") return "The firewall rule does not let anything through, so it stays.";
        if (!IsActive(text)) return "The firewall rule is already off.";
        if (ProgramOf(text) is not { } program) return "The firewall rule is not for one program.";
        if (InstallFolders.IsInside(program, Environment.GetFolderPath(Environment.SpecialFolder.Windows))) return "The firewall rule belongs to Windows.";
        return isGone(program) ? null : "The program of the firewall rule is still there.";
    }

    public static bool IsActive(string text) => Field(text, "Active") == "TRUE";

    /// <summary>The program a rule is for, or null when it is for something else.</summary>
    public static string? ProgramOf(string text)
    {
        var program = Environment.ExpandEnvironmentVariables(Field(text, "App") ?? string.Empty);
        return program.Length > 3 && char.IsAsciiLetter(program[0]) && program[1..3] == @":\" && Path.GetFullPath(program).Equals(program, StringComparison.OrdinalIgnoreCase) ? program : null;
    }

    /// <summary>A program on a drive that is not connected is not gone.</summary>
    public static bool IsGone(string program) => Directory.Exists(Path.GetPathRoot(program)) && !File.Exists(program);

    /// <summary>True when only the switch differs, so it is still the rule that was turned off.</summary>
    public static bool IsSameRule(string saved, string now) => Plain(saved) == Plain(now);

    /// <summary>The rule in words, such as "Example, incoming TCP (C:\Example\example.exe)".</summary>
    public static string Describe(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var program = ProgramOf(text) ?? string.Empty;
        var name = Field(text, "Name") is { Length: > 0 } given && !given.StartsWith('@') ? given : Path.GetFileNameWithoutExtension(program);
        var protocol = Field(text, "Protocol") switch { "6" => " TCP", "17" => " UDP", _ => string.Empty };
        return $"{name}, {(Field(text, "Dir") == "Out" ? "outgoing" : "incoming")}{protocol} ({program})";
    }

    private static string Plain(string text) => text.Replace("|Active=TRUE|", "|Active=FALSE|", StringComparison.Ordinal);

    // A field that is there twice is not trusted
    internal static string? Field(string text, string name)
    {
        var values = text.Split('|').Where(f => f.StartsWith($"{name}=", StringComparison.Ordinal)).Take(2).ToList();
        return values.Count == 1 ? values[0][(name.Length + 1)..] : null;
    }
}
