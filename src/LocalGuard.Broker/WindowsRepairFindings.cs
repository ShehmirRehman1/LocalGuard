using System.Globalization;
using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Broker;

/// <summary>
/// What Windows' own checks found. Both end with code 0 also when they found damage, and what they print is translated.
/// So the file check is read from its log, which is English everywhere, and the image check from its fixed state names.
/// </summary>
internal static partial class WindowsRepairFindings
{
    private const string NotReadable = "Windows finished the check. Its own answer is below.";
    private const int NamesShown = 5;

    [GeneratedRegex(@"\[SR\] (Repairing file (?<fixed>.+) from store|Cannot repair member file \[l:\d+\]['""](?<lost>[^'""]+)['""])", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex DamagedFileRegex();

    public static (bool Succeeded, string Summary) Refine(BrokerActionId action, (bool Succeeded, string Summary) judged, DateTime startedLocal, string output, Func<IEnumerable<string>> readLog)
    {
        if (!judged.Succeeded) return judged;
        try
        {
            return action switch
            {
                BrokerActionId.SfcVerifyOnly or BrokerActionId.SfcScanNow => ReadFileCheck(action == BrokerActionId.SfcScanNow, startedLocal, readLog()),
                BrokerActionId.DismCheckHealth or BrokerActionId.DismScanHealth => ReadImageState(action == BrokerActionId.DismScanHealth, output),
                _ => judged
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Quiet: the result itself says that only Windows' own words are there
            return (true, NotReadable);
        }
    }

    /// <summary>The log can be open in Windows at the same time.</summary>
    public static IEnumerable<string> ReadWindowsLog()
    {
        var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Logs", "CBS", "CBS.log");
        if (!File.Exists(file)) yield break;
        using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
        while (reader.ReadLine() is { } line) yield return line;
    }

    private static (bool Succeeded, string Summary) ReadFileCheck(bool repairs, DateTime startedLocal, IEnumerable<string> log)
    {
        var start = startedLocal.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
        var isFinished = false;
        SortedSet<string> found = new(StringComparer.OrdinalIgnoreCase), lost = new(StringComparer.OrdinalIgnoreCase);
        foreach (var line in log.Where(l => l.Contains("[SR]", StringComparison.Ordinal) && string.CompareOrdinal(l, start) >= 0))
        {
            isFinished |= line.Contains("[SR] Verify complete", StringComparison.Ordinal);
            var match = DamagedFileRegex().Match(line);
            if (match.Groups["fixed"].Success) found.Add(Path.GetFileName(match.Groups["fixed"].Value));
            if (match.Groups["lost"].Success) lost.Add(match.Groups["lost"].Value);
        }

        if (!isFinished) return (true, NotReadable);
        if (repairs && lost.Count > 0) return (false, $"Windows could not repair {Name(lost)}. Use \"{ButtonNames.RestoreImage}\", then try again.");
        found.UnionWith(lost);
        if (found.Count == 0) return (true, "Windows found no damaged system files.");
        return repairs
            ? (true, $"Windows found and repaired {Name(found)}.")
            : (false, $"Windows found {Name(found)}. Use \"{ButtonNames.RunRepair}\" next.");
    }

    private static string Name(SortedSet<string> files) =>
        $"{files.Count.ToString(CultureInfo.InvariantCulture)} damaged system file{(files.Count == 1 ? string.Empty : "s")}: {string.Join(", ", files.Take(NamesShown))}{(files.Count > NamesShown ? " and others" : string.Empty)}";

    private static (bool Succeeded, string Summary) ReadImageState(bool isDeep, string output) =>
        output.Split('\n', StringSplitOptions.TrimEntries).LastOrDefault(l => l is "Healthy" or "Repairable" or "NonRepairable") switch
        {
            "Healthy" when isDeep => (true, "Windows found no damage in its system image."),
            "Healthy" => (true, "Windows has no damage of its system image on record. The thorough check looks for new damage."),
            "Repairable" => (false, $"The system image of Windows is damaged and can be repaired. Use \"{ButtonNames.RestoreImage}\" next."),
            "NonRepairable" => (false, "The system image of Windows is damaged and cannot be repaired. Windows has to be installed again; your files can stay."),
            _ => (true, NotReadable)
        };
}
