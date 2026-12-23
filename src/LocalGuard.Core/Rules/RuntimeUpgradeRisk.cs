using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Rules;

/// <summary>A waiting update of a language runtime that tools installed for the old version may not survive.</summary>
public sealed record RuntimeUpgradeRisk(string Runtime, string CurrentVersion, string AvailableVersion, int DependentTools, string Detail)
{
    public string Summary => $"{Runtime} upgrade ({CurrentVersion} -> {AvailableVersion}) may affect {DependentTools} dependent package(s). {Detail}";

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
            "Global npm/pnpm/bun CLIs with native N-API addons or strict engines fields may break across a Node.js major release."),
        new("Python",
            u => u.Id.StartsWith("Python.Python", StringComparison.OrdinalIgnoreCase) || u.Name.StartsWith("Python 3.", StringComparison.OrdinalIgnoreCase),
            ["pip", "pipx", "uv", "poetry"], MinorVersionBreaksToo: true,
            "Existing pip/pipx/uv/poetry virtual environments and compiled wheels may require rebuilding after a Python minor/major upgrade."),
        new(".NET SDK / Runtime",
            u => u.Id.Contains("Microsoft.DotNet", StringComparison.OrdinalIgnoreCase),
            ["dotnet-tool"], MinorVersionBreaksToo: false,
            "Major .NET runtime shifts can affect global dotnet tools targeting a removed roll-forward major version.")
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
