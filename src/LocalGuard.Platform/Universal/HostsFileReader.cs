using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Universal;

internal static class HostsFileReader
{
    /// <summary>Ad-blocking hosts files can hold a hundred thousand lines. All are counted, this many are kept.</summary>
    public const int MaxKept = 500;

    public static void Read(string path, SecurityPosture posture, CheckScope check)
    {
        var entries = File.Exists(path) ? HostsFileParser.ExtractCustomEntries(File.ReadAllLines(path)) : [];
        posture.CustomHostsEntriesCount = entries.Count;
        posture.CustomHostsEntries = [.. entries.Take(MaxKept)];
        check.Found(entries.Count);
        if (entries.Count > MaxKept) check.Limit($"The first {MaxKept} of {entries.Count} entries are listed.");
    }
}
