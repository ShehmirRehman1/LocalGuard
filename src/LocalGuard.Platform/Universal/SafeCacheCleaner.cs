using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Platform.Universal;

public sealed class SafeCacheCleaner
{
    private readonly LocalGuardDb _db;
    private readonly ILocalGuardLogger _logger;

    public SafeCacheCleaner(LocalGuardDb db, ILocalGuardLogger? logger = null)
    {
        _db = db;
        _logger = logger ?? NullLocalGuardLogger.Instance;
    }

    public Task<(bool Succeeded, double ReclaimedMb, string Summary)> CleanSafeCachesAsync(CancellationToken ct = default) =>
        CleanSelectedCachesAsync(selectedCategoryIds: null, ct);

    public async Task<(bool Succeeded, double ReclaimedMb, string Summary)> CleanSelectedCachesAsync(
        IReadOnlyCollection<string>? selectedCategoryIds,
        CancellationToken ct = default)
    {
        var diagnostics = new UniversalDiagnosticsAdapter(_logger);
        var before = await diagnostics.CollectAsync(ct).ConfigureAwait(false);

        var selectedSet = selectedCategoryIds is null
            ? before.CacheFootprints.Where(c => c.IsSafeCache && c.IsSelectedForCleanup).Select(c => c.CategoryId).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : selectedCategoryIds.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var targets = before.CacheFootprints
            .Where(c => c.IsSafeCache && c.Exists && selectedSet.Contains(c.CategoryId))
            .ToList();


        if (targets.Count == 0)
        {
            return (true, 0, "No safe cache categories selected or present to clean.");
        }

        var notes = new List<string>();
        var itemsRemoved = 0;
        var failed = 0;

        foreach (var target in targets)
        {
            if (ct.IsCancellationRequested) break;

            switch (target.CategoryId)
            {
                case "npm-cache":
                {
                    var npmCmd = OperatingSystem.IsWindows() ? "npm.cmd" : "npm";
                    if (ProcessRunner.CommandExists(npmCmd))
                    {
                        var res = await ProcessRunner.RunAsync(npmCmd, ["cache", "clean", "--force"], 30000, ct).ConfigureAwait(false);
                        notes.Add($"npm cache clean: {ProcessRunner.Describe(res)}");
                        if (res is not { Started: true, TimedOut: false, ExitCode: 0 }) failed++;
                    }
                    if (OperatingSystem.IsWindows())
                    {
                        var npmLogs = Path.Combine(target.Path, "_logs");
                        var deletedLogs = DeleteFilesSafe(npmLogs, maxAge: null, _logger, ct);
                        itemsRemoved += deletedLogs;
                        if (deletedLogs > 0) notes.Add($"Deleted {deletedLogs} npm log(s)");
                    }
                    break;
                }
                case "pnpm-store":
                {
                    var pnpmCmd = OperatingSystem.IsWindows() ? "pnpm.cmd" : "pnpm";
                    if (ProcessRunner.CommandExists(pnpmCmd))
                    {
                        var res = await ProcessRunner.RunAsync(pnpmCmd, ["store", "prune"], 30000, ct).ConfigureAwait(false);
                        notes.Add($"pnpm store prune: {ProcessRunner.Describe(res)}");
                        if (res is not { Started: true, TimedOut: false, ExitCode: 0 }) failed++;
                    }
                    break;
                }
                case "pnpm-cache":
                case "nuget-http-cache":
                case "cargo-cache":
                case "go-build-cache":
                {
                    var deleted = DeleteFilesSafe(target.Path, maxAge: null, _logger, ct);
                    itemsRemoved += deleted;
                    notes.Add($"{target.Category}: removed {deleted} file(s)");
                    break;
                }
                case "pip-cache":
                {
                    if (ProcessRunner.CommandExists("pip"))
                    {
                        var res = await ProcessRunner.RunAsync("pip", ["cache", "purge"], 25000, ct).ConfigureAwait(false);
                        notes.Add($"pip cache purge: {ProcessRunner.Describe(res)}");
                        if (res is not { Started: true, TimedOut: false, ExitCode: 0 }) failed++;
                    }
                    else
                    {
                        var deleted = DeleteFilesSafe(target.Path, maxAge: null, _logger, ct);
                        itemsRemoved += deleted;
                        notes.Add($"pip cache: removed {deleted} file(s)");
                    }
                    break;
                }
                case "uv-cache":
                {
                    if (ProcessRunner.CommandExists("uv"))
                    {
                        var res = await ProcessRunner.RunAsync("uv", ["cache", "clean"], 25000, ct).ConfigureAwait(false);
                        notes.Add($"uv cache clean: {ProcessRunner.Describe(res)}");
                        if (res is not { Started: true, TimedOut: false, ExitCode: 0 }) failed++;
                    }
                    else
                    {
                        var deleted = DeleteFilesSafe(target.Path, maxAge: null, _logger, ct);
                        itemsRemoved += deleted;
                        notes.Add($"uv cache: removed {deleted} file(s)");
                    }
                    break;
                }
                case "homebrew-cache":
                {
                    if (ProcessRunner.CommandExists("brew"))
                    {
                        var res = await ProcessRunner.RunAsync("brew", ["cleanup", "--prune=all"], 30000, ct).ConfigureAwait(false);
                        notes.Add($"brew cleanup: {ProcessRunner.Describe(res)}");
                        if (res is not { Started: true, TimedOut: false, ExitCode: 0 }) failed++;
                    }
                    break;
                }
                case "user-temp-old":
                {
                    var deleted = DeleteFilesSafe(target.Path, maxAge: TimeSpan.FromDays(7), _logger, ct);
                    itemsRemoved += deleted;
                    notes.Add($"User Temp (>7d): removed {deleted} file(s)");
                    break;
                }
                case "crash-dumps-old":
                {
                    var deleted = DeleteFilesSafe(target.Path, maxAge: TimeSpan.FromDays(14), _logger, ct);
                    itemsRemoved += deleted;
                    notes.Add($"CrashDumps (>14d): removed {deleted} file(s)");
                    break;
                }
            }
        }

        var after = await diagnostics.CollectAsync(ct).ConfigureAwait(false);
        // A place that could not be measured both times is left out of the total and named instead
        var measured = targets
            .Select(t => (t.CategoryId, Before: t.SizeMb, After: after.CacheFootprints.Find(c => c.CategoryId.Equals(t.CategoryId, StringComparison.OrdinalIgnoreCase)) is { } now ? now.SizeMb : 0))
            .ToList();
        var unmeasured = measured.Where(m => m.Before is null || m.After is null).Select(m => m.CategoryId).ToList();
        var reclaimed = Math.Max(0, Math.Round(measured.Where(m => m.Before is not null && m.After is not null).Sum(m => m.Before!.Value - m.After!.Value), 2));
        if (unmeasured.Count > 0) notes.Add($"Not measured: {string.Join(", ", unmeasured)}");
        if (ct.IsCancellationRequested) notes.Add("Stopped before the end");
        var isComplete = failed == 0 && unmeasured.Count == 0 && !ct.IsCancellationRequested;
        var summary = $"{(failed == 0 && !ct.IsCancellationRequested ? "Cache cleanup complete" : "Cache cleanup finished only in part")} ({reclaimed:F1} MB reclaimed across {targets.Count} category(ies)). {string.Join("; ", notes)}";

        _logger.Info("SafeCacheCleaner", summary);

        _db.AppendCleanupHistory(new CleanupHistoryRecord
        {
            Category = string.Join(", ", targets.Select(t => t.CategoryId)),
            ReclaimedMb = reclaimed,
            ItemsRemoved = itemsRemoved,
            Details = summary
        });

        _db.AppendAudit(new AuditRecord
        {
            Source = "SafeCacheCleaner",
            Action = "CleanSafeCaches",
            Target = string.Join(",", targets.Select(t => t.CategoryId)),
            Reason = "User requested selected safe cache cleanup",
            PrivilegeLevel = "StandardUser",
            Result = $"Reclaimed {reclaimed:F1} MB ({itemsRemoved} files)",
            VerificationStatus = isComplete ? "Verified" : "Partial",
            Details = summary
        });

        return (failed == 0, reclaimed, summary);
    }

    internal static int DeleteFilesSafe(string directoryPath, TimeSpan? maxAge, ILocalGuardLogger logger, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath)) return 0;

        if (HasReparsePointAncestorOrTarget(directoryPath))
        {
            logger.Warn("SafeCacheCleaner", $"Refusing cleanup because path or ancestor is a symlink/junction: '{directoryPath}'");
            return 0;
        }

        var deleted = 0;
        var cutoffUtc = maxAge.HasValue ? DateTime.UtcNow.Subtract(maxAge.Value) : DateTime.MaxValue;
        var stack = new Stack<string>();
        stack.Push(Path.GetFullPath(directoryPath));

        while (stack.Count > 0)
        {
            if (ct.IsCancellationRequested) break;
            var currentDir = stack.Pop();

            try
            {
                if ((File.GetAttributes(currentDir) & FileAttributes.ReparsePoint) != 0)
                {
                    logger.Warn("SafeCacheCleaner", $"Skipped symlink/junction directory '{currentDir}'");
                    continue;
                }

                foreach (var subDir in Directory.EnumerateDirectories(currentDir))
                {
                    if (ct.IsCancellationRequested) break;
                    try
                    {
                        if ((File.GetAttributes(subDir) & FileAttributes.ReparsePoint) == 0)
                        {
                            stack.Push(subDir);
                        }
                        else
                        {
                            logger.Warn("SafeCacheCleaner", $"Skipped symlink/junction subdirectory '{subDir}'");
                        }
                    }
                    catch (Exception ex)
                    {
                        logger.Warn("SafeCacheCleaner", $"Skipped unreadable directory '{subDir}'", ex);
                    }
                }

                foreach (var file in Directory.EnumerateFiles(currentDir))
                {
                    if (ct.IsCancellationRequested) break;
                    try
                    {
                        var attrs = File.GetAttributes(file);
                        if ((attrs & FileAttributes.ReparsePoint) != 0)
                        {
                            logger.Warn("SafeCacheCleaner", $"Skipped symlink file '{file}'");
                            continue;
                        }
                        if (maxAge.HasValue && File.GetLastWriteTimeUtc(file) >= cutoffUtc)
                        {
                            continue;
                        }
                        File.Delete(file);
                        deleted++;
                    }
                    catch (Exception ex)
                    {
                        logger.Warn("SafeCacheCleaner", $"Skipped locked or inaccessible file '{file}'", ex);
                    }
                }
            }
            catch (Exception ex)
            {
                logger.Warn("SafeCacheCleaner", $"Could not enumerate directory '{currentDir}' during cleanup", ex);
            }
        }

        return deleted;
    }

    private static bool HasReparsePointAncestorOrTarget(string path)
    {
        try
        {
            var dir = new DirectoryInfo(Path.GetFullPath(path));
            while (dir is not null)
            {
                if (dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
                dir = dir.Parent;
            }
            return false;
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("SafeCacheCleaner", $"'{path}' could not be checked, so it is left alone", ex);
            return true;
        }
    }
}
