using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Universal;

/// <summary>A file, or a folder with everything in it.</summary>
public sealed record SpaceItem(string Path, long Bytes, DateTime LastChangedUtc)
{
    public string Name => System.IO.Path.GetFileName(Path.TrimEnd(System.IO.Path.DirectorySeparatorChar)) is { Length: > 0 } name ? name : Path;
    public string Folder => System.IO.Path.GetDirectoryName(Path) ?? string.Empty;
    public double SizeMb => Bytes / 1048576.0;
}

/// <param name="Folders">The folders directly in the searched place, biggest first.</param>
/// <param name="NotReadable">Folders Windows did not let this user open. What is in them is missing from every number here.</param>
/// <param name="OnlineOnly">Files that are only in the cloud. They take no space on this PC, so they are not counted.</param>
/// <param name="IsComplete">False when the person stopped the search.</param>
public sealed record SpaceReport(IReadOnlyList<SpaceItem> Files, IReadOnlyList<SpaceItem> Folders, long Bytes, long FileCount, int NotReadable, long OnlineOnly, bool IsComplete);

/// <summary>
/// Finds what takes the most space. It only reads names and sizes, never content, and changes nothing. Walking everything and keeping the
/// largest follows czkawka (MIT) and Sifty (MIT).
/// </summary>
public static class SpaceFinder
{
    private const FileAttributes RecallOnOpen = (FileAttributes)0x40000;
    private const FileAttributes RecallOnRead = (FileAttributes)0x400000;

    private static readonly EnumerationOptions Everything = new() { AttributesToSkip = FileAttributes.None, IgnoreInaccessible = false };

    /// <param name="progress">Told the number of files seen so far, about every 20,000 files.</param>
    public static SpaceReport Find(string root, int top, Action<long>? progress, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentOutOfRangeException.ThrowIfLessThan(top, 1);
        var search = new Search(top, progress, ct);
        var here = new List<DirectoryInfo>();
        search.ReadFolder(new DirectoryInfo(root), here, isRoot: true);
        var folders = new SpaceItem[here.Count];
        Parallel.For(0, here.Count, new ParallelOptions { MaxDegreeOfParallelism = 4 }, i => folders[i] = search.Walk(here[i]));
        return search.Finish([.. folders.OrderByDescending(f => f.Bytes).Take(top)]);
    }

    private sealed class Search(int top, Action<long>? progress, CancellationToken ct)
    {
        private readonly PriorityQueue<SpaceItem, long> _biggest = new();
        private readonly Lock _lock = new();
        private long _bytes, _files, _onlineOnly;
        private int _notReadable;

        public SpaceItem Walk(DirectoryInfo start)
        {
            long bytes = 0;
            var open = new Stack<DirectoryInfo>([start]);
            var inside = new List<DirectoryInfo>();
            while (!ct.IsCancellationRequested && open.TryPop(out var folder))
            {
                inside.Clear();
                bytes += ReadFolder(folder, inside, isRoot: false);
                foreach (var next in inside) open.Push(next);
            }

            return new SpaceItem(start.FullName, bytes, start.LastWriteTimeUtc);
        }

        /// <summary>Counts the files of one folder and collects the folders in it.</summary>
        public long ReadFolder(DirectoryInfo folder, List<DirectoryInfo> inside, bool isRoot)
        {
            long bytes = 0;
            try
            {
                foreach (var entry in folder.EnumerateFileSystemInfos("*", Everything))
                {
                    if (ct.IsCancellationRequested) return bytes;
                    if (entry is DirectoryInfo next)
                    {
                        // A link leads to files that are counted at their real place, or on another drive
                        if (!entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || (entry.LinkTarget is null && (entry.Attributes & RecallOnOpen) == FileAttributes.None)) inside.Add(next);
                    }
                    else if (entry is FileInfo file)
                    {
                        bytes += Count(file);
                    }
                }
            }
            catch (Exception ex) when (!isRoot && ex is UnauthorizedAccessException or IOException)
            {
                // Quiet: the number of these folders is part of the result
                Interlocked.Increment(ref _notReadable);
            }

            return bytes;
        }

        private long Count(FileInfo file)
        {
            if ((file.Attributes & (FileAttributes.Offline | RecallOnRead)) != FileAttributes.None)
            {
                Interlocked.Increment(ref _onlineOnly);
                return 0;
            }

            if (file.Attributes.HasFlag(FileAttributes.ReparsePoint) && file.LinkTarget is not null) return 0;
            var size = file.Length;
            Interlocked.Add(ref _bytes, size);
            var seen = Interlocked.Increment(ref _files);
            if (seen % 20_000 == 0) progress?.Invoke(seen);
            lock (_lock)
            {
                if (_biggest.Count < top) _biggest.Enqueue(new SpaceItem(file.FullName, size, file.LastWriteTimeUtc), size);
                else if (_biggest.TryPeek(out _, out var smallest) && size > smallest) _biggest.EnqueueDequeue(new SpaceItem(file.FullName, size, file.LastWriteTimeUtc), size);
            }

            return size;
        }

        public SpaceReport Finish(List<SpaceItem> folders)
        {
            if (_notReadable > 0) RunContext.Log.Info("SpaceFinder", $"{_notReadable} folders could not be opened, so they are not in the result.");
            return new SpaceReport([.. _biggest.UnorderedItems.Select(i => i.Element).OrderByDescending(f => f.Bytes)], folders, _bytes, _files, _notReadable, _onlineOnly, !ct.IsCancellationRequested);
        }
    }
}
