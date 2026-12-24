namespace LocalGuard.Core.Rules;

/// <summary>Programs that belong to Windows itself, by name.</summary>
public static class WindowsParts
{
    // Only names that nothing else uses, so that somebody's own program is never blamed on Windows
    private static readonly HashSet<string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "System", "explorer", "svchost", "dwm", "winlogon", "wininit", "csrss", "lsass", "services", "spoolsv", "taskhostw", "vmms", "dllhost",
        "SearchHost", "SearchIndexer", "ShellExperienceHost", "StartMenuExperienceHost", "RuntimeBroker", "sihost", "ctfmon", "SystemSettings"
    };

    public static bool Has(string program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return Names.Contains(program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? program[..^4] : program);
    }
}
