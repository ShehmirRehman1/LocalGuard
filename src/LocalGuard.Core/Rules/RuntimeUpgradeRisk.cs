using System.Globalization;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Rules;

/// <summary>A waiting update of a language runtime that tools installed for the old version may not survive.</summary>
public sealed record RuntimeUpgradeRisk(string Runtime, string CurrentVersion, string AvailableVersion, int DependentTools, string Detail)
{
    public string Summary => $"{Words.Count(DependentTools, "tool on this PC needs", "tools on this PC need")} {Runtime}. {Detail}";

    public static IEnumerable<RuntimeUpgradeRisk> Find(DeviceScanSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return Known.SelectMany(known => FindFor(known, snapshot));
    }

    private sealed record KnownRuntime(string Name, Func<PendingUpdateItem, bool> Matches, string[] ToolSources, bool MinorVersionBreaksToo, string Detail);

    private static readonly KnownRuntime[] Known =
    [
        new("Node.js",
            u => u.Id.Contains("NodeJS", StringComparison.OrdinalIgnoreCase) || u.Name.StartsWith("Node.js", StringComparison.OrdinalIgnoreCase),
            ["npm", "pnpm", "bun"], MinorVersionBreaksToo: false,
            "After a big new version some of them have to be installed again."),
        new("Python",
            u => u.Id.StartsWith("Python.Python", StringComparison.OrdinalIgnoreCase) || u.Name.StartsWith("Python 3.", StringComparison.OrdinalIgnoreCase),
            ["pip", "pipx", "uv", "poetry"], MinorVersionBreaksToo: true,
            "After a new version they have to be installed again, and so do projects with a Python of their own."),
        new(".NET SDK / Runtime",
            u => u.Id.Contains("Microsoft.DotNet", StringComparison.OrdinalIgnoreCase),
            ["dotnet-tool"], MinorVersionBreaksToo: false,
            "After a big new version some of them have to be updated too.")
    ];

    private static IEnumerable<RuntimeUpgradeRisk> FindFor(KnownRuntime known, DeviceScanSnapshot snapshot)
    {
        var tools = snapshot.SoftwareInventory.Applications.Count(a => known.ToolSources.Contains(a.Source, StringComparer.Ordinal));
        if (tools == 0) yield break;

        foreach (var update in snapshot.Updates.PendingUpdates.Where(known.Matches))
        {
            var from = MajorMinor(update.CurrentVersion);
            var to = MajorMinor(update.AvailableVersion);
            if (to.Major > from.Major || (known.MinorVersionBreaksToo && to.Major == from.Major && to.Minor > from.Minor))
            {
                yield return new RuntimeUpgradeRisk(known.Name, update.CurrentVersion, update.AvailableVersion, tools, known.Detail);
            }
        }
    }

    /// <summary>A part that is not a number is null, and a comparison with null is never true, so an unreadable version gives no warning.</summary>
    private static (long? Major, long? Minor) MajorMinor(string version)
    {
        var parts = (version ?? string.Empty).Trim().TrimStart('v', 'V').Split(['-', '+', ' '], 2)[0].Split('.');
        return (Number(parts, 0), Number(parts, 1));
    }

    private static long? Number(string[] parts, int index) =>
        index < parts.Length && long.TryParse(string.Concat(parts[index].TakeWhile(char.IsAsciiDigit)), NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : null;
}
