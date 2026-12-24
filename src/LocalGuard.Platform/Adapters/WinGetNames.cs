using System.Text.RegularExpressions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <param name="Id">Such as Example.Paint. For an app that WinGet does not know, the entry itself.</param>
/// <param name="Entry">What the app is called in the list of Windows or of the Store.</param>
internal sealed record WinGetRow(string Name, string Id, string Version, string Entry);

/// <summary>
/// The list of installed apps that WinGet makes for people. Its export has only ids. This one has the names, also of Store apps that
/// Windows only knows by a technical name, and says which entry of Windows belongs to which app.
/// </summary>
internal static partial class WinGetNames
{
    private const int AnswerTimeoutMs = 20_000;

    /// <summary>Empty when WinGet gave no answer. Then apps keep their ids as names.</summary>
    public static async Task<IReadOnlyList<WinGetRow>> ReadAsync(CancellationToken ct)
    {
        var answer = await WinGetCommand.RunAsync(["list", "--details", "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (answer is { Started: true, TimedOut: false, ExitCode: 0 }) return Parse(answer.StdOut);
        RunContext.Log.Warn("WinGet", $"The names of the apps are missing ({ProcessRunner.Describe(answer)}).");
        return [];
    }

    internal static List<WinGetRow> Parse(string details)
    {
        ArgumentNullException.ThrowIfNull(details);
        var rows = new List<WinGetRow>();
        var lines = details.Split('\n').Select(l => l.TrimEnd()).ToList();
        for (var i = 0; i + 1 < lines.Count; i++)
        {
            if (Title().Match(lines[i]) is not { Success: true } title) continue;
            var version = lines[i + 1][(lines[i + 1].IndexOfAny([':', '\uFF1A']) + 1)..].Trim();
            var entry = Entry().Match(title.Groups["id"].Value); // an app that WinGet does not know has its entry as id
            for (var next = i + 1; !entry.Success && next < lines.Count && !Title().IsMatch(lines[next]); next++) entry = Entry().Match(lines[next]);
            if (entry.Success) rows.Add(new WinGetRow(title.Groups["name"].Value, title.Groups["id"].Value, version, entry.Groups["key"].Success ? entry.Groups["key"].Value : $"{entry.Groups["package"].Value}_{entry.Groups["maker"].Value}"));
        }

        return rows;
    }

    /// <summary>
    /// Gives apps the names of the list. An entry is connected only when WinGet names the same version for it: an older copy beside
    /// the new one can have holes and has to stay visible.
    /// </summary>
    internal static void Apply(IEnumerable<InstalledApplication> apps, IReadOnlyList<WinGetRow> rows)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var byId = rows.ToLookup(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var byEntry = rows.ToLookup(r => r.Entry, StringComparer.OrdinalIgnoreCase);
        foreach (var app in apps.Where(a => a.PackageId is not null))
        {
            if (app.Source.StartsWith("WinGet", StringComparison.OrdinalIgnoreCase))
            {
                if (byId[app.PackageId!].FirstOrDefault() is { } row) app.Name = AppNames.Shown(row.Name);
                app.WindowsEntries = [.. byId[app.PackageId!].Where(r => r.Version == app.Version).Select(r => r.Entry).Distinct(StringComparer.OrdinalIgnoreCase)];
            }
            else if (app.Source.Equals("MicrosoftStore", StringComparison.OrdinalIgnoreCase) && app.PackageId!.StartsWith(app.Name + "_", StringComparison.OrdinalIgnoreCase) && byEntry[app.PackageId].FirstOrDefault() is { } known)
            {
                app.Name = known.Name;
            }
        }
    }

    // "(2/60) Example Chat [Example.Chat]". With a single app there is no number.
    [GeneratedRegex(@"^(\(\d+/\d+\) )?(?<name>\S.*) \[(?<id>[^\[\]\s][^\[\]]*)\]$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Title();

    // The words before it are translated, this part is not
    [GeneratedRegex(@"(^|\s)(ARP\\(Machine|User)\\[^\\]+\\(?<key>.+)|MSIX\\(?<package>[^_\s]+)_[^\s]*_(?<maker>[^_\s]+))$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Entry();
}
