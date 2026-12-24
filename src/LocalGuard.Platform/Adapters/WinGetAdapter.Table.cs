using System.Text;
using System.Text.RegularExpressions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>Reads the text table printed by <c>winget upgrade</c>, whatever language WinGet displays it in.</summary>
public sealed partial class WinGetAdapter
{
    // WinGet's own "nothing to do" exit codes: NO_APPLICATIONS_FOUND and UPDATE_NOT_APPLICABLE
    private const int NoApplicationsFound = unchecked((int)0x8A150014);
    private const int UpdateNotApplicable = unchecked((int)0x8A15002B);

    private sealed record TableColumns(int HeaderIndex, int Id, int Version, int Available, int? Source)
    {
        /// <summary>A sentence between two tables has letters where the space between two columns would be.</summary>
        public bool Fits(string line) => line.Length > Available && new[] { Id, Version, Available }.All(c => line[c - 1] is ' ' or '\0');
    }

    [GeneratedRegex(@"[^\s\0][^\s]*", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex HeaderWordRegex();

    internal static string? DescribeUpgradeListFailure(ProcessRunResult res)
    {
        if (DescribeCheckFailure("WinGet", res, res.ExitCode) is { } failure) return failure;
        var lines = SplitTableLines(res.StdOut);
        if (lines.Exists(IsSeparator)) return FindColumns(lines) is null ? "WinGet returned a table that could not be read." : null;
        return res.ExitCode is 0 or NoApplicationsFound or UpdateNotApplicable
            ? null
            : $"WinGet reported an error (exit code 0x{res.ExitCode:X8}).";
    }

    /// <summary>WinGet prints a second table for apps that it updates only when they are named, which LocalGuard always does.</summary>
    public static List<PendingUpdateItem> ParseUpgradeTable(string output, bool includeTruncatedIds = false, bool skipMsStore = true)
    {
        var items = new List<PendingUpdateItem>();
        var lines = SplitTableLines(output);
        if (FindColumns(lines) is not { } columns) return items;

        for (var i = columns.HeaderIndex + 1; i < lines.Count; i++)
        {
            var line = lines[i];
            if (i + 1 < lines.Count && IsSeparator(lines[i + 1]))
            {
                if (ReadHeader(line, i) is not { } next) break;
                columns = next;
                continue;
            }

            if (IsSeparator(line) || !columns.Fits(line)) continue;

            var name = Cell(line, 0, columns.Id);
            var id = Cell(line, columns.Id, columns.Version);
            var available = Cell(line, columns.Available, columns.Source ?? line.Length);
            var rowSource = columns.Source is { } source ? Cell(line, source, line.Length) : string.Empty;

            if (skipMsStore && rowSource.Equals("msstore", StringComparison.OrdinalIgnoreCase)) continue;

            // Package IDs never contain spaces, so such a row is a summary sentence and not a package
            var truncatedId = HasTruncation(id);
            if (string.IsNullOrWhiteSpace(id) || id.Contains(' ') || (truncatedId && !includeTruncatedIds)) continue;

            items.Add(new PendingUpdateItem
            {
                Name = AppNames.Shown(name),
                Id = id,
                CurrentVersion = Cell(line, columns.Version, columns.Available),
                AvailableVersion = available,
                Source = "WinGet",
                RequiresElevation = true,
                SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage,
                IsTruncated = truncatedId
            });
        }

        return items;
    }

    private static TableColumns? FindColumns(List<string> lines)
    {
        var separator = lines.FindIndex(IsSeparator);
        if (separator > 0)
        {
            if (ReadHeader(lines[separator - 1], separator - 1) is { } columns) return columns;
        }

        var header = lines.FindIndex(l =>
            l.Contains("Name", StringComparison.Ordinal) &&
            l.Contains("Id", StringComparison.Ordinal) &&
            l.Contains("Version", StringComparison.Ordinal) &&
            l.Contains("Available", StringComparison.Ordinal));
        if (header < 0) return null;

        var id = lines[header].IndexOf("Id", StringComparison.Ordinal);
        var version = lines[header].IndexOf("Version", StringComparison.Ordinal);
        var available = lines[header].IndexOf("Available", StringComparison.Ordinal);
        var source = lines[header].IndexOf("Source", StringComparison.Ordinal);
        return id > 0 && version > id && available > version
            ? new TableColumns(header, id, version, available, source > available ? source : null)
            : null;
    }

    /// <summary>Column titles are translated, but their order never changes: Name, Id, Version, Available[, Source]</summary>
    private static TableColumns? ReadHeader(string line, int index)
    {
        var words = HeaderWordRegex().Matches(line);
        return words.Count is 4 or 5 ? new TableColumns(index, words[1].Index, words[2].Index, words[3].Index, words.Count == 5 ? words[4].Index : null) : null;
    }

    private static List<string> SplitTableLines(string output) =>
        output.Split('\n').Select(raw =>
        {
            // WinGet redraws its progress spinner with carriage returns; only the last redraw is the real line
            var line = raw.TrimEnd('\r');
            return PadWideCharacters(line[(line.LastIndexOf('\r') + 1)..]);
        }).ToList();

    // WinGet aligns by screen width, where East Asian characters take two cells. A filler keeps index == column.
    private static string PadWideCharacters(string line)
    {
        if (!line.Any(IsWide)) return line;
        var sb = new StringBuilder(line.Length * 2);
        foreach (var ch in line)
        {
            sb.Append(ch);
            if (IsWide(ch)) sb.Append('\0');
        }
        return sb.ToString();
    }

    private static bool IsWide(char ch) =>
        ch is >= '\u1100' and <= '\u115F' or >= '\u2E80' and <= '\uA4CF' or >= '\uAC00' and <= '\uD7A3'
            or >= '\uF900' and <= '\uFAFF' or >= '\uFE30' and <= '\uFE6F' or >= '\uFF00' and <= '\uFF60' or >= '\uFFE0' and <= '\uFFE6';

    private static bool IsSeparator(string line) => line.Trim() is { Length: >= 10 } trimmed && trimmed.All(c => c == '-');

    private static string Cell(string line, int start, int end)
    {
        if (start >= line.Length) return string.Empty;
        return line[start..Math.Min(end, line.Length)].Replace("\0", string.Empty).Trim();
    }

    private static bool HasTruncation(string? value) =>
        !string.IsNullOrEmpty(value) && (value.Contains('…') || value.Contains("...", StringComparison.Ordinal));
}
