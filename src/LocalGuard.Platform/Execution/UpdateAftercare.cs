using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Platform.Execution;

/// <summary>Everything after a batch of updates: does each app still start, is the new version there, and going back when an app is broken.</summary>
public sealed class UpdateAftercare(UpdateStartCheck startCheck, UpdateVerifier verifier, PackageRollback rollback, LocalGuardDb db)
{
    /// <param name="results">Batch results, updated in place.</param>
    /// <param name="mayAskForAdmin">False when nobody may be there to answer Windows.</param>
    /// <param name="readApps">Reads the installed apps after the updates; null asks the package managers.</param>
    public async Task RunAsync(IReadOnlyList<UpdateItemResult> results, bool openToTest, bool goBack, bool mayAskForAdmin, Func<Task<IReadOnlyList<InstalledApplication>?>>? readApps = null)
    {
        ArgumentNullException.ThrowIfNull(results);
        // Files that wait for the restart would look damaged or missing
        await startCheck.RunAsync([.. results.Where(r => !r.NeedsRestart)], openToTest).ConfigureAwait(false);
        await verifier.VerifyAsync(results, readApps is null ? null : await readApps().ConfigureAwait(false)).ConfigureAwait(false);
        foreach (var result in results.Where(r => r.StartProblem is not null)) await HandleBrokenAsync(result, goBack, mayAskForAdmin).ConfigureAwait(false);
    }

    private async Task HandleBrokenAsync(UpdateItemResult result, bool goBack, bool mayAskForAdmin)
    {
        var update = result.Update;
        result.Outcome = UpdateOutcome.Failed;
        db.RecordBrokenUpdate(update, result.StartProblem!, DateTimeOffset.UtcNow);
        if (!UpdateVerifier.CanGoBack(result))
        {
            result.Details = $"{update.Name} does not start after its update. {result.StartProblem} LocalGuard cannot put the old version back for this app.";
            return;
        }

        if (!goBack || (update.SuggestedBrokerAction.HasValue && !mayAskForAdmin))
        {
            result.Details = $"{update.Name} does not start after its update. {result.StartProblem} You can put version {update.CurrentVersion} back in Recovery → Rollback History.";
            return;
        }

        var (succeeded, message) = await rollback.RunAsync(update.Source, update.Id, update.CurrentVersion, $"It does not start after the update to {update.AvailableVersion}: {result.StartProblem}", CancellationToken.None).ConfigureAwait(false);
        result.WentBack = succeeded && await verifier.IsInstalledAsync(result, update.CurrentVersion).ConfigureAwait(false);
        result.Details = result.WentBack
            ? $"{update.Name} did not start after its update. {result.StartProblem} LocalGuard put version {update.CurrentVersion} back and waits for a version newer than {update.AvailableVersion}. Until then, security fixes of the new version are missing."
            : $"{update.Name} does not start after its update. {result.StartProblem} Putting version {update.CurrentVersion} back {(succeeded ? "could not be confirmed" : "failed")}: {message}";
    }
}
