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
    public async Task<CleaningResult> CleanSelectedCachesAsync(IReadOnlyCollection<string>? selectedCategoryIds, CancellationToken ct = default)
    {
        var places = findPlaces()
            .Where(p => p.IsCleanable && p.Folders.Any(Directory.Exists) && (selectedCategoryIds?.Contains(p.Id, StringComparer.OrdinalIgnoreCase) ?? p.IsChosen))
            .ToList();
        if (places.Count == 0) return new CleaningResult(0, []);

        var cleaned = new List<CleanedPlace>();
        var (removed, reclaimed) = (0, 0.0);
        foreach (var place in places)
        {
            if (ct.IsCancellationRequested)
            {
                cleaned.Add(new CleanedPlace(place.Title, "Not cleaned, because it was stopped before.", CleaningEnd.Stopped));
                continue;
            }

            if (place.Programs.Any(_isRunning) || CachePlaces.IsInUse(place))
            {
                cleaned.Add(new CleanedPlace(place.Title, "The app is open, so it kept its files.", CleaningEnd.AppIsOpen));
                continue;
            }

            var before = await Task.Run(() => CachePlaces.MeasureMb(place, _logger, CancellationToken.None), CancellationToken.None).ConfigureAwait(false);
            int deleted;
            string said;
            CleaningEnd end;
            try
            {
                (deleted, said, end) = await EmptyAsync(place, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Quiet: what was emptied before must still be recorded, and the summary says that it was stopped
                (deleted, said, end) = (0, "Stopped before the end.", CleaningEnd.Stopped);
            }

            var after = await Task.Run(() => CachePlaces.MeasureMb(place, _logger, CancellationToken.None), CancellationToken.None).ConfigureAwait(false);

            removed += deleted;
            if (before is { } old && after is { } now)
            {
                reclaimed += Math.Max(0, old - now);
            }
            else
            {
                said += " Its size could not be measured.";
                if (end == CleaningEnd.Done) end = CleaningEnd.NotMeasured;
            }

            cleaned.Add(new CleanedPlace(place.Title, said, end));
        }

        var result = new CleaningResult(Math.Round(reclaimed, 2), cleaned);
        Record(places, result, removed);
        return result;
    }

    private async Task<(int Deleted, string Said, CleaningEnd End)> EmptyAsync(CachePlace place, CancellationToken ct)
    {
        if (place.Tool is { } tool && ProcessRunner.CommandExists(tool.Command))
        {
            var result = await ProcessRunner.RunAsync(tool.Command, tool.Arguments, ToolTimeoutMs, ct).ConfigureAwait(false);
            var logs = tool.AlsoEmpty is { } rest ? DeleteFiles(Path.Combine(place.Path, rest), null, _logger, ct).Deleted : 0;
            return (logs, NoteOf(tool.Command, result), Succeeded(result) ? CleaningEnd.Done : CleaningEnd.Failed);
        }

        if (place.Tool is { IsOnlyWay: true } missing) return (0, $"{missing.Command} was not found.", CleaningEnd.Failed);

        var (deleted, skipped) = (0, 0);
        foreach (var folder in place.Folders)
        {
            var (d, s) = await Task.Run(() => DeleteFiles(folder, place.MinAge, _logger, ct), CancellationToken.None).ConfigureAwait(false);
            deleted += d;
            skipped += s;
        }

        return (deleted, $"{Words.Count(deleted, "file")} deleted{(skipped > 0 ? $", {skipped} in use and left alone" : string.Empty)}.", CleaningEnd.Done);
    }

    /// <summary>Tools print warnings and version notices also when all went well, so their words are shown only when they failed.</summary>
    internal static string NoteOf(string command, ProcessRunResult result)
    {
        var tool = Path.GetFileNameWithoutExtension(command);
        return Succeeded(result) ? $"Cleaned by {tool}." : $"{tool} could not clean it, {ProcessRunner.Describe(result).TrimEnd('.')}.";
    }

    private static bool Succeeded(ProcessRunResult result) => result is { Started: true, TimedOut: false, ExitCode: 0 };

    private void Record(List<CachePlace> places, CleaningResult result, int removed)
    {
        var details = result.Details;
        _logger.Info("SafeCacheCleaner", $"{result.Message} {details.Replace("\n", " ", StringComparison.Ordinal)}");
        db.AppendCleanupHistory(new CleanupHistoryRecord { Category = places.Count == 1 ? places[0].Title : Words.Count(places.Count, "place"), ReclaimedMb = result.FreedMb, ItemsRemoved = removed, Details = details });
        db.AppendAudit(new AuditRecord
        {
            Source = "SafeCacheCleaner",
            Action = "CleanSafeCaches",
            Target = string.Join(",", places.Select(p => p.Id)),
            Reason = "Chosen places were cleaned",
            PrivilegeLevel = "StandardUser",
            Result = $"Reclaimed {result.FreedMb:F1} MB ({removed} files)",
            VerificationStatus = result.IsComplete ? "Verified" : "Partial",
            Details = details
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
