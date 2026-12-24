using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Adapters;

namespace LocalGuard.Platform.Execution;

/// <summary>
/// Checks each update against what is really installed instead of trusting the package manager's exit code, and saves
/// rollback records for everything that changed. Runs even after a cancellation, because applied updates stay applied.
/// </summary>
public sealed class UpdateVerifier(LocalGuardDb db, ILocalGuardLogger logger, IOpenApps openApps, TimeSpan? checkLimit = null)
{
    private readonly TimeSpan _checkLimit = checkLimit ?? TimeSpan.FromMinutes(2);

    /// <param name="results">Batch results, updated in place.</param>
    /// <param name="postScanApps">Inventory from a post-update scan; when null, the owning package managers are asked directly.</param>
    public async Task VerifyAsync(IReadOnlyList<UpdateItemResult> results, IReadOnlyList<InstalledApplication>? postScanApps)
    {
        ArgumentNullException.ThrowIfNull(results);
        var inventories = new Dictionary<string, IReadOnlyList<InstalledApplication>>(StringComparer.OrdinalIgnoreCase);

        foreach (var result in results.Where(r => r.Started))
        {
            using var timeout = new CancellationTokenSource(_checkLimit); // for each update, so that the last ones of a long list are checked too
            var apps = postScanApps ?? await ReadInventoryAsync(result.Adapter, inventories, timeout.Token).ConfigureAwait(false);
            result.ObservedVersion = FindInstalledVersion(apps, result.Update);

            if (result is { Outcome: UpdateOutcome.Failed, FoundNothingToUpdate: true, ObservedVersion: { } now } && IsComparable(now) && IsComparable(result.Update.AvailableVersion) &&
                PackageRegistryHttpClient.CompareVersions(now, result.Update.AvailableVersion) >= 0)
            {
                result.Outcome = UpdateOutcome.Succeeded;
                result.Details = $"Version {now} was already installed, usually as a part of another update.";
            }

            bool? confirmed = null;
            if (result.Outcome != UpdateOutcome.Cancelled && result.Adapter is not null)
            {
                result.SmokePassed = await TryCheckAsync(result, a => a.VerifySmokeAsync(result.Update.Id, timeout.Token)).ConfigureAwait(false);
                if (result.Outcome == UpdateOutcome.Succeeded)
                {
                    confirmed = await TryCheckAsync(result, a => a.ConfirmUpdateInstalledAsync(result.Update.Id, timeout.Token)).ConfigureAwait(false);
                }
            }

            Evaluate(result, confirmed);
            CheckOldVersionStillRuns(result);
            CheckWasRunning(result);
            RecordRollback(result);
            RememberOutcome(result);
        }
    }

    public static string SummarizeStatus(UpdateBatchResult batch)
    {
        ArgumentNullException.ThrowIfNull(batch);
        if (batch.Cancelled) return "Cancelled";
        if (batch.Items.Any(i => i.Outcome == UpdateOutcome.Failed)) return "PartialFailure";
        var succeeded = batch.Items.Where(i => i.Outcome == UpdateOutcome.Succeeded).ToList();
        if (succeeded.Count == 0) return "NoChanges";
        return succeeded.TrueForAll(i => i.Verified) ? "Verified" : "Unverified";
    }

    public static bool CanGoBack(UpdateItemResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return result.Adapter?.Capabilities.HasFlag(AdapterCapabilities.Rollback) == true && IsRollbackVersion(result.Update.CurrentVersion);
    }

    /// <summary>Asks the package manager again whether exactly this version is installed now.</summary>
    public async Task<bool> IsInstalledAsync(UpdateItemResult result, string version)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(version);
        using var timeout = new CancellationTokenSource(_checkLimit);
        var apps = await ReadInventoryAsync(result.Adapter, new(StringComparer.OrdinalIgnoreCase), timeout.Token).ConfigureAwait(false);
        result.ObservedVersion = FindInstalledVersion(apps, result.Update);
        return result.ObservedVersion is { } observed && SameVersion(observed, version);
    }

    public static bool IsRollbackVersion(string? version) =>
        !string.IsNullOrWhiteSpace(version) &&
        char.IsAsciiLetterOrDigit(version.Trim()[0]) &&
        !version.Trim().StartsWith("WSL", StringComparison.OrdinalIgnoreCase) &&
        version.Any(char.IsAsciiDigit);

    private static void Evaluate(UpdateItemResult result, bool? confirmed)
    {
        if (result.Outcome != UpdateOutcome.Succeeded) return;

        var observed = result.ObservedVersion;
        string? problem;
        if (result.SmokePassed == false)
        {
            problem = "The program did not answer after the update.";
        }
        else if (result.NeedsRestart && observed is not null && SameVersion(observed, result.Update.CurrentVersion))
        {
            problem = $"Until then version {observed} stays in use.";
        }
        else if (confirmed.HasValue)
        {
            problem = confirmed.Value ? null : "The update is still reported as pending.";
        }
        else if (string.IsNullOrWhiteSpace(observed) || !IsComparable(observed) || !IsComparable(result.Update.AvailableVersion))
        {
            problem = "Could not confirm the installed version.";
        }
        else if (SameVersion(observed, result.Update.AvailableVersion) ||
                 PackageRegistryHttpClient.CompareVersions(observed, result.Update.AvailableVersion) >= 0 && !SameVersion(observed, result.Update.CurrentVersion))
        {
            problem = null;
        }
        else if (SameVersion(observed, result.Update.CurrentVersion))
        {
            problem = $"The package manager reported success, but version {observed} is still installed.";
            result.ChangedNothing = true;
        }
        else
        {
            problem = $"Installed version is {observed}; expected {result.Update.AvailableVersion}.";
        }

        result.Verified = problem is null && result.StartProblem is null;
        if (problem is not null) result.Details = $"{result.Details} {problem}".Trim();
    }

    /// <summary>A hole is only closed for real once the old version stops running.</summary>
    private void CheckOldVersionStillRuns(UpdateItemResult result)
    {
        if (result.Outcome != UpdateOutcome.Succeeded || result.ChangedNothing || result.Update.InstallFolder is not { } folder) return;
        if (!openApps.Find(folder).Any(a => a.StartedUtc < result.BatchStartedUtc)) return;
        result.NeedsReopen = true;
        result.Details = $"{result.Details} The old version is still running. Close {result.Update.Name} and open it again to finish.".Trim();
    }

    /// <summary>Many installers refuse while their app runs, and only say "error". Some apps show no window, only an icon next to the clock.</summary>
    private void CheckWasRunning(UpdateItemResult result)
    {
        if (result.Outcome != UpdateOutcome.Failed || result.Update.InstallFolder is not { } folder) return;
        if (!openApps.Find(folder).Any(a => a.StartedUtc < result.BatchStartedUtc)) return;
        result.Details = $"{result.Details} {result.Update.Name} was running during the update, and that can be the reason. Quit it, also as a small icon next to the clock, or let LocalGuard close open apps, then update it again.".Trim();
    }

    /// <summary>Counts failed attempts, so that an update that never works is not retried forever.</summary>
    private void RememberOutcome(UpdateItemResult result)
    {
        if (result.StartProblem is not null) return; // counted by the aftercare
        if (result.Outcome == UpdateOutcome.Failed || result.ChangedNothing) db.RecordUpdateFailure(result.Update, result.Details, DateTimeOffset.UtcNow);
        else if (result.Verified) db.ClearUpdateFailures(result.Update.Source, result.Update.Id);
    }

    private void RecordRollback(UpdateItemResult result)
    {
        var update = result.Update;
        var changed = !string.IsNullOrWhiteSpace(result.ObservedVersion) && !SameVersion(result.ObservedVersion, update.CurrentVersion);
        var unchanged = !string.IsNullOrWhiteSpace(result.ObservedVersion) && !changed;
        if (result.StartProblem is null && ((unchanged && !result.NeedsRestart) || !(changed || result.Outcome == UpdateOutcome.Succeeded))) return;
        if (!CanGoBack(result)) return;

        db.AppendRollbackRecord(new PackageRollbackRecord
        {
            Source = update.Source,
            PackageId = update.Id,
            PackageName = update.Name,
            PreviousVersion = update.CurrentVersion,
            NewVersion = changed ? result.ObservedVersion! : update.AvailableVersion,
            RolledBack = false,
            InstallFolder = update.InstallFolder,
            Notes = result.Verified
                ? "Kept during the update. The new version was found on this PC."
                : "Kept during the update. The new version could not be confirmed."
        });
    }

    private async Task<IReadOnlyList<InstalledApplication>> ReadInventoryAsync(
        IPackageManagerAdapter? adapter,
        Dictionary<string, IReadOnlyList<InstalledApplication>> cache,
        CancellationToken ct)
    {
        if (adapter is null || !adapter.Capabilities.HasFlag(AdapterCapabilities.Discover)) return [];
        if (cache.TryGetValue(adapter.Id, out var cached)) return cached;
        IReadOnlyList<InstalledApplication> apps = [];
        try
        {
            apps = (await adapter.DiscoverInstalledAsync(ct).ConfigureAwait(false)).Applications;
        }
        catch (Exception ex)
        {
            logger.Warn("UpdateVerifier", $"Could not re-read installed versions from {adapter.Id}", ex);
        }
        cache[adapter.Id] = apps;
        return apps;
    }

    private async Task<bool?> TryCheckAsync(UpdateItemResult result, Func<IPackageManagerAdapter, Task<bool>> check)
    {
        try
        {
            return await check(result.Adapter!).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.Warn("UpdateVerifier", $"The check after the update of {result.Update.Id} could not run", ex);
            return null;
        }
    }

    private async Task<bool?> TryCheckAsync(UpdateItemResult result, Func<IPackageManagerAdapter, Task<bool?>> check)
    {
        try
        {
            return await check(result.Adapter!).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger.Warn("UpdateVerifier", $"Whether {result.Update.Id} is installed could not be asked", ex);
            return null;
        }
    }

    internal static string? FindInstalledVersion(IReadOnlyList<InstalledApplication> apps, PendingUpdateItem update)
    {
        var source = SourcePrefix(update.Source);
        var sameSource = apps.Where(a => SourcePrefix(a.Source).Equals(source, StringComparison.OrdinalIgnoreCase)).ToList();
        var matches = sameSource.Where(a => update.Id.Equals(a.PackageId, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0) matches = sameSource.Where(a => a.Name.Equals(update.Name, StringComparison.OrdinalIgnoreCase)).ToList();

        // Side-by-side installs can list several versions; the newest one is what the update produced.
        return matches
            .Select(a => a.Version)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .OrderByDescending(v => v, Comparer<string>.Create(PackageRegistryHttpClient.CompareVersions))
            .FirstOrDefault();
    }

    private static string SourcePrefix(string source) => source.Split(':')[0].Trim();
    private static bool IsComparable(string version) => version.Any(char.IsAsciiDigit);
    internal static bool SameVersion(string left, string right) =>
        left.Trim().TrimStart('v', 'V').Equals(right.Trim().TrimStart('v', 'V'), StringComparison.OrdinalIgnoreCase);
}
