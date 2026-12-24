using LocalGuard.Core.Storage;

namespace LocalGuard.Broker;

/// <summary>
/// Deletes old files below a folder. Everyone may write to some of these folders, so each file is opened first and deleted only
/// when the open file is really at the expected place.
/// </summary>
internal static class OldFileCleanup
{
    public static (int Removed, int Skipped) Delete(string folder, TimeSpan minAge, CancellationToken ct)
    {
        if (!Directory.Exists(folder)) return (0, 0);
        if (BrokerProgramHelpers.HasReparsePointInPath(folder)) return (0, 1);

        var cutoff = DateTime.UtcNow - minAge;
        var (removed, skipped) = (0, 0);
        var oldFolders = new List<string>();
        var waiting = new Stack<string>([FileHandles.RealPath(folder)]);
        while (waiting.TryPop(out var current))
        {
            ct.ThrowIfCancellationRequested();
            foreach (var entry in ReadEntries(current, ref skipped))
            {
                ct.ThrowIfCancellationRequested();
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (entry is DirectoryInfo)
                {
                    waiting.Push(entry.FullName);
                    if (entry.CreationTimeUtc < cutoff) oldFolders.Add(entry.FullName);
                }
                else if (FileAge.SinceUtc(entry) < cutoff)
                {
                    if (TryDelete(entry.FullName, cutoff)) removed++;
                    else skipped++;
                }
            }
        }

        // Inner folders come later in the list. One that still holds something stays.
        for (var i = oldFolders.Count - 1; i >= 0; i--)
        {
            if (!ReadEntries(oldFolders[i], ref skipped).Any()) TryDelete(oldFolders[i], DateTime.MaxValue);
        }

        return (removed, skipped);
    }

    /// <summary>Deletes one old file, such as the memory image of a Windows crash.</summary>
    public static (int Removed, int Skipped) DeleteFile(string file, TimeSpan minAge)
    {
        var cutoff = DateTime.UtcNow - minAge;
        if (!File.Exists(file) || FileAge.SinceUtc(new FileInfo(file)) >= cutoff) return (0, 0);
        return TryDelete(file, cutoff) ? (1, 0) : (0, 1);
    }

    private static FileSystemInfo[] ReadEntries(string folder, ref int skipped)
    {
        try
        {
            return new DirectoryInfo(folder).GetFileSystemInfos();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            skipped++;
            return [];
        }
    }

    /// <summary>The last check before a file is gone: it must really be at this place, not be a link, and still be old.</summary>
    internal static bool TryDelete(string path, DateTime cutoff)
    {
        try
        {
            using var handle = FileHandles.OpenForDelete(path);
            if (!FileHandles.PathOf(handle).Equals(path, StringComparison.OrdinalIgnoreCase) || File.GetAttributes(handle).HasFlag(FileAttributes.ReparsePoint) || FileAge.Later(File.GetCreationTimeUtc(handle), File.GetLastWriteTimeUtc(handle)) >= cutoff) return false;
            FileHandles.Delete(handle);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false; // Quiet: in use, so it stays and is counted as skipped
        }
    }
}
