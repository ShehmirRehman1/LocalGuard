using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Security;

/// <summary>Judges the places Microsoft Defender was told to ignore. Malware adds itself there.</summary>
public static class AntivirusExclusions
{
    private static readonly string[] RiskyFolderNames = ["temp", "tmp", "downloads", "appdata", "roaming", "local", "users", "programdata", "windows", "system32", "public", "desktop"];
    private static readonly string[] RiskyExtensions = ["exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi", "com", "sys"];
    private static readonly string[] RiskyProcesses = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "explorer.exe", "svchost.exe"];

    public static SecurityCheckResult Check(IReadOnlyCollection<string> paths, IReadOnlyCollection<string> processes, IReadOnlyCollection<string> extensions)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(processes);
        ArgumentNullException.ThrowIfNull(extensions);

        List<string> risky =
        [
            .. paths.Where(IsRiskyPath),
            .. processes.Where(p => RiskyProcesses.Contains(LastPart(p), StringComparer.OrdinalIgnoreCase)),
            .. extensions.Where(e => RiskyExtensions.Contains(e.Trim().TrimStart('*', '.'), StringComparer.OrdinalIgnoreCase))
        ];
        var total = paths.Count + processes.Count + extensions.Count;

        return new SecurityCheckResult
        {
            Id = "defender.exclusions",
            Title = "Places the antivirus skips",
            Status = risky.Count > 0 ? HealthStatus.AttentionRequired : HealthStatus.Healthy,
            PlainSummary = risky.Count > 0
                ? $"Microsoft Defender ignores {Words.Count(risky.Count, "place")} where malware often hides: {string.Join(", ", risky.Take(3))}."
                : total == 0
                    ? "Microsoft Defender ignores nothing."
                    : $"Microsoft Defender ignores {Words.Count(total, "place")}, but no typical hiding place. Check that you know what is there.",
            TechnicalDetails = total == 0 ? "No exclusions" : string.Join("; ", paths.Concat(processes).Concat(extensions)),
            RecommendedActionText = risky.Count > 0
                ? "Remove what you did not add yourself: Windows Security > Virus & threat protection > Manage settings > Exclusions."
                : null
        };
    }

    private static bool IsRiskyPath(string path)
    {
        var clean = path.Trim().TrimEnd('\\', '*');
        if (clean.Split('\\') is [_, var parent, _] && parent.Equals("Users", StringComparison.OrdinalIgnoreCase)) return true; // everything of one person
        return clean.Length <= 2 || RiskyFolderNames.Contains(LastPart(clean).Trim('%'), StringComparer.OrdinalIgnoreCase);
    }

    private static string LastPart(string path) => path[(path.LastIndexOf('\\') + 1)..];
}
