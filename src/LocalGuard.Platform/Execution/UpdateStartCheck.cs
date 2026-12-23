using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Execution;

/// <summary>
/// Finds out whether an app still starts after its update. It says "does not start" only with proof: a damaged or missing program,
/// or a crash that Windows recorded. Everything else counts as not known.
/// </summary>
public sealed class UpdateStartCheck(IOpenApps openApps, ICrashRecords crashes, TimeSpan watchFor)
{
    public static readonly TimeSpan DefaultWatch = TimeSpan.FromSeconds(12);

    // The clocks of the crash record and of the process list differ by a few milliseconds
    private static readonly TimeSpan ClockError = TimeSpan.FromSeconds(1);

    /// <param name="results">Finished updates, changed in place.</param>
    /// <param name="openToTest">Also opens apps that were not open. Only apps with one clear program and nothing running.</param>
    public async Task RunAsync(IReadOnlyList<UpdateItemResult> results, bool openToTest)
    {
        ArgumentNullException.ThrowIfNull(results);
        var updated = results.Where(r => r.Started && r.Outcome is UpdateOutcome.Succeeded or UpdateOutcome.Failed && r.Update.InstallFolder is not null).ToList();
        foreach (var result in updated) result.StartProblem ??= FindDamage(result);

        var opened = new List<UpdateItemResult>();
        if (openToTest) opened.AddRange(updated.Where(r => r.Outcome == UpdateOutcome.Succeeded && r.StartProblem is null && r.OpenedProgram is null && TryOpen(r)));

        var watched = updated.Where(r => r.OpenedProgram is not null && r.StartProblem is null).ToList();
        if (watched.Count == 0) return;
        await Task.Delay(watchFor).ConfigureAwait(false);

        // The updates are done, so stopping the batch must not stop the look at their result
        var records = await crashes.ReadAsync(watched.Min(r => r.OpenedUtc) - ClockError, CancellationToken.None).ConfigureAwait(false);
        foreach (var result in watched) Judge(result, records?.Crashes);
        foreach (var result in opened) await CloseAgainAsync(result).ConfigureAwait(false);
    }

    private static string? FindDamage(UpdateItemResult result)
    {
        if (result.ProgramsBefore.Count == 0) return null;
        if (result.ProgramsBefore.FirstOrDefault(p => File.Exists(p) && ProgramFiles.IsDamaged(p) == true) is { } damaged) return $"{Path.GetFileName(damaged)} is damaged.";

        // After a good update the program may just have a new place
        return result.Outcome == UpdateOutcome.Failed && ProgramFiles.FindWhole(result.Update.InstallFolder!).Count == 0 ? "The failed update removed the program." : null;
    }

    private bool TryOpen(UpdateItemResult result)
    {
        var folder = result.Update.InstallFolder!;
        if (openApps.Find(folder).Count > 0 || ProgramFiles.FindMain(ProgramFiles.FindWhole(folder)) is not { } main) return false;
        result.Open(openApps, new OpenApp(main, 0, DateTimeOffset.UtcNow, HasWindow: true));
        return result.OpenedProgram is not null;
    }

    private void Judge(UpdateItemResult result, IReadOnlyList<CrashRecord>? records)
    {
        var isRunning = openApps.Find(result.Update.InstallFolder!).Any(a => a.StartedUtc >= result.OpenedUtc - ClockError);
        if (isRunning)
        {
            result.Details = $"{result.Details} It was opened and runs.".Trim();
            return;
        }

        var crash = records?.FirstOrDefault(c => c.ProgramStartedUtc >= result.OpenedUtc - ClockError && c.Program.Equals(result.OpenedProgram, StringComparison.OrdinalIgnoreCase));
        if (crash is not null) result.StartProblem = $"It crashes when it is opened (code {crash.Code}).";
        else result.Details = $"{result.Details} It was opened but does not run any more, without a recorded crash. Please open it once yourself.".Trim();
    }

    private async Task CloseAgainAsync(UpdateItemResult result)
    {
        var own = openApps.Find(result.Update.InstallFolder!).Where(a => a.HasWindow && a.StartedUtc >= result.OpenedUtc - ClockError).ToList();
        if (own.Count > 0) await openApps.CloseAsync(own, CancellationToken.None).ConfigureAwait(false);
        if (openApps.Find(result.Update.InstallFolder!).Count > 0) result.Details = $"{result.Details} It is still open after the test.".Trim();
    }
}
