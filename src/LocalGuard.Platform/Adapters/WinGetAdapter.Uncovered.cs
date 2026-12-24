using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>Finds desktop apps that WinGet lists but cannot connect to any source, so LocalGuard cannot update them.</summary>
public sealed partial class WinGetAdapter
{
    private const string RegistryIdPrefix = @"ARP\";

    private sealed record ListedPackage(string Name, string Id, string Version, string Source);

    /// <summary>The list is null when WinGet gave no answer. The search runs in the copy of the list that WinGet keeps on this PC.</summary>
    public async Task<(List<UncoveredApp>? Apps, string? Problem)> FindUncoveredAsync(IReadOnlyList<InstalledApplication> installed, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(installed);
        var res = await _winget(["list", "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeCheckFailure("WinGet", res) is { } failure) return (null, failure);
        if (ParseList(res.StdOut) is not { Count: > 0 } rows) return (null, "WinGet returned a list of apps that could not be read.");

        // The end of the id is the name of the entry in the Windows list. Entries ending in .sdb are settings, not apps.
        var registry = installed.Where(a => a.Source.Equals("WindowsRegistry", StringComparison.OrdinalIgnoreCase) && a.PackageId is not null)
            .ToLookup(a => a.PackageId!, StringComparer.OrdinalIgnoreCase);
        var unknown = rows
            .Where(r => r.Source.Length == 0 && r.Id.StartsWith(RegistryIdPrefix, StringComparison.OrdinalIgnoreCase) && !r.Id.EndsWith(".sdb", StringComparison.OrdinalIgnoreCase))
            .Select(r => registry[r.Id[(r.Id.LastIndexOf('\\') + 1)..]].FirstOrDefault())
            .OfType<InstalledApplication>()
            .Where(a => !UncoveredApps.IsCoveredElsewhere(a, installed))
            .DistinctBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        using var gate = new SemaphoreSlim(4, 4);
        var apps = await Task.WhenAll(unknown.Select(async app =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try { return await LookUpAsync(app, ct).ConfigureAwait(false); }
            finally { gate.Release(); }
        })).ConfigureAwait(false);

        var failed = apps.Count(a => a.Reason == UncoveredReason.CouldNotSearch);
        return ([.. apps], failed == 0 ? null : $"WinGet could not be searched for {failed} of these apps.");
    }

    private async Task<UncoveredApp> LookUpAsync(InstalledApplication app, CancellationToken ct)
    {
        var found = new UncoveredApp { Name = app.Name, Version = app.Version, Publisher = app.Publisher ?? string.Empty };
        var name = UncoveredApps.CleanName(app.Name);
        var res = await _winget(["search", "--name", name, "--source", "winget", "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (res is { Started: true, TimedOut: false, ExitCode: NoApplicationsFound }) return found;
        if (res is not { Started: true, TimedOut: false, ExitCode: 0 } || ParseList(res.StdOut) is not { } rows)
        {
            Logger.Info(Id, $"The search for {name} gave no answer ({ProcessRunner.Describe(res)}).");
            found.Reason = UncoveredReason.CouldNotSearch;
            return found;
        }

        if (rows.Where(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && !HasTruncation(r.Id)).ToList() is not [var match]) return found;
        found.OfferedId = match.Id;
        found.OfferedVersion = match.Version;
        found.Reason = UncoveredApps.Judge(app.Version, app.Publisher, match.Id, match.Version);
        return found;
    }

    /// <summary>Reads a list or search table by position, because its titles are translated. The source, when shown, is the last of four or five columns.</summary>
    private static List<ListedPackage>? ParseList(string output)
    {
        var lines = SplitTableLines(output);
        var separator = lines.FindIndex(IsSeparator);
        if (separator < 1) return null;
        var titles = HeaderWordRegex().Matches(lines[separator - 1]).Select(m => m.Index).ToList();
        if (titles.Count is < 3 or > 5) return null;

        var rows = new List<ListedPackage>();
        foreach (var line in lines.Skip(separator + 1).Where(l => !string.IsNullOrWhiteSpace(l)))
        {
            var versionEnd = titles.Count > 3 ? titles[3] : line.Length;
            var id = Cell(line, titles[1], titles[2]);
            if (id.Length > 0) rows.Add(new ListedPackage(Cell(line, 0, titles[1]), id, Cell(line, titles[2], versionEnd), titles.Count > 3 ? Cell(line, titles[^1], line.Length) : string.Empty));
        }

        return rows;
    }
}
