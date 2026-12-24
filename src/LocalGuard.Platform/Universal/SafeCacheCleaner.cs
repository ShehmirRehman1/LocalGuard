using LocalGuard.Core.Guide;
using System.Diagnostics;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Platform.Universal;

/// <summary>Empties the chosen places of <see cref="CachePlaces"/>. An app that is open keeps its cache.</summary>
/// <param name="findPlaces">Always given by the caller, so that a test can never empty the real caches of the PC it runs on.</param>
public sealed class SafeCacheCleaner(LocalGuardDb db, Func<IReadOnlyList<CachePlace>> findPlaces, ILocalGuardLogger? logger = null, Func<string, bool>? isRunning = null)
{
    private const int ToolTimeoutMs = 60000;
    private readonly ILocalGuardLogger _logger = logger ?? NullLocalGuardLogger.Instance;
    private readonly Func<string, bool> _isRunning = isRunning ?? IsRunning;

    /// <param name="selectedCategoryIds">Null for the places that are ticked without being asked.</param>
    public async Task<(bool Succeeded, double ReclaimedMb, string Summary)> CleanSelectedCachesAsync(IReadOnlyCollection<string>? selectedCategoryIds, CancellationToken ct = default)
    {
        var places = findPlaces()
            .Where(p => p.IsCleanable && p.Folders.Any(Directory.Exists) && (selectedCategoryIds?.Contains(p.Id, StringComparer.OrdinalIgnoreCase) ?? p.IsChosen))
            .ToList();
        if (places.Count == 0) return (true, 0, "No safe cache categories selected or present to clean.");

        var notes = new List<string>();
        var (removed, reclaimed, freedPlaces, isComplete) = (0, 0.0, 0, true);
        foreach (var place in places)
        {
            if (ct.IsCancellationRequested) break;
            if (place.Programs.Any(_isRunning) || CachePlaces.IsInUse(place))
            {
                notes.Add($"{place.Title}: left alone, because the app is open");
                isComplete = false;
                continue;
            }

            var before = await Task.Run(() => CachePlaces.MeasureMb(place, _logger, CancellationToken.None), CancellationToken.None).ConfigureAwait(false);
            int deleted;
            string note;
            bool isDone;
            try
            {
                (deleted, note, isDone) = await EmptyAsync(place, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Quiet: what was emptied before must still be recorded, and the summary says that it was stopped
                (deleted, note, isDone) = (0, $"{place.Title}: stopped", false);
            }

            var after = await Task.Run(() => CachePlaces.MeasureMb(place, _logger, CancellationToken.None), CancellationToken.None).ConfigureAwait(false);

            removed += deleted;
            notes.Add(note);
            isComplete &= isDone;
            if (before is { } old && after is { } now)
            {
                reclaimed += Math.Max(0, old - now);
                if (old > now) freedPlaces++;
            }
            else
            {
                notes.Add($"Not measured: {place.Title}");
                isComplete = false;
            }
        }

        if (ct.IsCancellationRequested)
        {
            notes.Add("Stopped before the end");
            isComplete = false;
        }

        reclaimed = Math.Round(reclaimed, 2);
        var summary = $"{(isComplete ? "Cache cleanup complete" : "Cache cleanup finished only in part")} ({reclaimed:F1} MB freed in {freedPlaces} place{(freedPlaces == 1 ? string.Empty : "s")}). {string.Join("; ", notes)}";
        Record(places, reclaimed, removed, summary, isComplete);
        return (isComplete, reclaimed, summary);
    }

    private async Task<(int Deleted, string Note, bool IsDone)> EmptyAsync(CachePlace place, CancellationToken ct)
    {
        if (place.Tool is { } tool && ProcessRunner.CommandExists(tool.Command))
        {
            var result = await ProcessRunner.RunAsync(tool.Command, tool.Arguments, ToolTimeoutMs, ct).ConfigureAwait(false);
            var logs = tool.AlsoEmpty is { } rest ? DeleteFiles(Path.Combine(place.Path, rest), null, _logger, ct).Deleted : 0;
            return (logs, NoteOf(place.Title, tool.Command, result), Succeeded(result));
        }

        if (place.Tool is { IsOnlyWay: true } missing) return (0, $"{place.Title}: left alone, because {missing.Command} was not found", false);

        var (deleted, skipped) = (0, 0);
        foreach (var folder in place.Folders)
        {
            var (d, s) = await Task.Run(() => DeleteFiles(folder, place.MinAge, _logger, ct), CancellationToken.None).ConfigureAwait(false);
            deleted += d;
            skipped += s;
        }

        return (deleted, $"{place.Title}: {Words.Count(deleted, "file")} deleted{(skipped > 0 ? $", {skipped} in use and left alone" : string.Empty)}", true);
    }

    /// <summary>Tools print warnings and version notices also when all went well, so their words are shown only when they failed.</summary>
    internal static string NoteOf(string title, string command, ProcessRunResult result)
    {
        var tool = Path.GetFileNameWithoutExtension(command);
        return Succeeded(result) ? $"{title}: cleaned by {tool}" : $"{title}: {tool} could not clean it. {ProcessRunner.Describe(result)}";
    }

    private static bool Succeeded(ProcessRunResult result) => result is { Started: true, TimedOut: false, ExitCode: 0 };

    private void Record(List<CachePlace> places, double reclaimed, int removed, string summary, bool isComplete)
    {
        _logger.Info("SafeCacheCleaner", summary);
        db.AppendCleanupHistory(new CleanupHistoryRecord { Category = string.Join(", ", places.Select(p => p.Id)), ReclaimedMb = reclaimed, ItemsRemoved = removed, Details = summary });
        db.AppendAudit(new AuditRecord
        {
            Source = "SafeCacheCleaner",
            Action = "CleanSafeCaches",
            Target = string.Join(",", places.Select(p => p.Id)),
            Reason = "User requested selected safe cache cleanup",
            PrivilegeLevel = "StandardUser",
            Result = $"Reclaimed {reclaimed:F1} MB ({removed} files)",
            VerificationStatus = isComplete ? "Verified" : "Partial",
            Details = summary
        });
    }

    private static bool IsRunning(string program)
    {
        var found = Process.GetProcessesByName(program);
        foreach (var process in found) process.Dispose();
        return found.Length > 0;
    }

    /// <summary>Deletes files below a folder and never follows a link out of it.</summary>
    internal static (int Deleted, int Skipped) DeleteFiles(string folder, TimeSpan? minAge, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) return (0, 0);
        if (IsBehindLink(folder))
        {
            logger.Warn("SafeCacheCleaner", $"'{folder}' is a link or lies behind one, so it is left alone");
            return (0, 1);
        }

        var cutoff = minAge is { } age ? DateTime.UtcNow - age : DateTime.MaxValue;
        var (deleted, skipped) = (0, 0);
        var waiting = new Stack<DirectoryInfo>([new DirectoryInfo(Path.GetFullPath(folder))]);
        while (!ct.IsCancellationRequested && waiting.TryPop(out var current))
        {
            FileSystemInfo[] entries;
            try
            {
                entries = current.GetFileSystemInfos();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.Warn("SafeCacheCleaner", $"The folder '{current.FullName}' could not be read, so it is left alone", ex);
                skipped++;
                continue;
            }

            foreach (var entry in entries.Where(e => !e.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                if (ct.IsCancellationRequested) break;
                if (entry is DirectoryInfo sub)
                {
                    waiting.Push(sub);
                    continue;
                }

                if (FileAge.SinceUtc(entry) >= cutoff) continue;
                try
                {
                    entry.Delete();
                    deleted++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    skipped++; // Quiet: in use; the number is part of the summary and the log
                }
            }
        }

        return (deleted, skipped);
    }

    private static bool IsBehindLink(string path)
    {
        try
        {
            for (var folder = new DirectoryInfo(Path.GetFullPath(path)); folder is not null; folder = folder.Parent)
            {
                if (folder.Exists && folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("SafeCacheCleaner", $"'{path}' could not be checked, so it is left alone", ex);
            return true;
        }
    }
}
