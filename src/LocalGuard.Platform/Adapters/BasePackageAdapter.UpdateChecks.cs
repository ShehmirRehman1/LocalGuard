using System.Collections.Concurrent;
using System.Text.Json;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>Shared rules for telling "nothing to update" apart from "the check did not work".</summary>
public abstract partial class BasePackageAdapter
{
    /// <summary>Returns a plain-English reason when the command did not produce a trustworthy answer; otherwise null.</summary>
    /// <param name="tool">Name shown to the user.</param>
    /// <param name="res">Process result.</param>
    /// <param name="okExitCodes">Exit codes that count as an answer. Defaults to 0.</param>
    public static string? DescribeCheckFailure(string tool, ProcessRunResult res, params int[] okExitCodes)
    {
        ArgumentNullException.ThrowIfNull(res);
        ArgumentNullException.ThrowIfNull(okExitCodes);
        if (!res.Started) return $"{tool} could not be started.";
        if (res.TimedOut) return $"{tool} did not answer in time.";
        var ok = okExitCodes.Length == 0 ? res.ExitCode == 0 : okExitCodes.Contains(res.ExitCode);
        return ok ? null : $"{tool} reported an error ({ProcessRunner.Describe(res)}).";
    }

    /// <summary>Same as <see cref="DescribeCheckFailure"/>, and also rejects output that is not the expected JSON.</summary>
    protected static string? DescribeJsonCheckFailure(string tool, ProcessRunResult res, params int[] okExitCodes)
    {
        var reason = DescribeCheckFailure(tool, res, okExitCodes);
        if (reason is not null || string.IsNullOrWhiteSpace(res.StdOut)) return reason;
        try
        {
            using var doc = JsonDocument.Parse(res.StdOut.Trim());
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("error", out var error) &&
                   error.ValueKind == JsonValueKind.Object &&
                   (error.TryGetProperty("code", out _) || error.TryGetProperty("summary", out _) || error.TryGetProperty("message", out _)) &&
                   !error.TryGetProperty("latest", out _)
                ? $"{tool} reported an error."
                : null;
        }
        catch (JsonException)
        {
            // Quiet: the returned text becomes the reason of the failed check
            return $"{tool} returned output that could not be read.";
        }
    }

    /// <summary>Names newer versions that the user told the package manager not to take. Null when there are none.</summary>
    protected static string? HeldBack(string tool, IEnumerable<string> names)
    {
        var held = names.ToList();
        return held.Count == 0 ? null : $"Held back in {tool}, so not offered here: {string.Join(", ", held)}.";
    }

    protected AdapterUpdateCheckResult FailedCheck(string reason)
    {
        Logger.Warn(Id, $"Update check failed: {reason}");
        return new AdapterUpdateCheckResult { AdapterId = Id, CheckFailed = true, Note = reason };
    }

    protected AdapterDiscoveryResult FailedDiscovery(string reason)
    {
        Logger.Warn(Id, $"Package listing failed: {reason}");
        return new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, DiscoveryFailed = true, Note = reason };
    }

    /// <summary>Leaves out tools that came from a folder or a repository. Something else in the registry can have the same name.</summary>
    protected static AdapterDiscoveryResult OnlyFromRegistry(AdapterDiscoveryResult installed, string packagesLabel)
    {
        ArgumentNullException.ThrowIfNull(installed);
        var own = installed.Applications.RemoveAll(a => a.InstallLocation is not null);
        if (own > 0) RunContext.Current?.Check?.Limit($"{own} {packagesLabel} came from a folder or a repository, so there is no list to compare them with.");
        return installed;
    }

    /// <summary>Compares installed packages with an online registry, for managers without their own "outdated" command.</summary>
    protected async Task<AdapterUpdateCheckResult> CheckAgainstRegistryAsync(
        AdapterDiscoveryResult installed,
        string packagesLabel,
        string registryLabel,
        Func<string, Task<string?>> getLatestVersion,
        Action<PendingUpdateItem>? configure,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(getLatestVersion);
        if (installed.DiscoveryFailed) return FailedCheck(installed.Note ?? $"Installed {packagesLabel} could not be listed.");

        var apps = installed.Applications.Where(a => !string.IsNullOrWhiteSpace(a.PackageId)).ToList();
        var result = new AdapterUpdateCheckResult { AdapterId = Id };
        if (apps.Count == 0) return result;

        using var gate = new SemaphoreSlim(4, 4);
        var pending = new ConcurrentBag<PendingUpdateItem>();
        var unanswered = 0;
        await Task.WhenAll(apps.Select(async app =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                // Without the installed version nobody can say whether it is old
                var latest = string.IsNullOrWhiteSpace(app.Version) ? null : await getLatestVersion(app.PackageId!).ConfigureAwait(false);
                if (latest is null)
                {
                    Interlocked.Increment(ref unanswered);
                    return;
                }
                if (!PackageRegistryHttpClient.IsNewerVersion(app.Version, latest)) return;

                var item = new PendingUpdateItem
                {
                    Name = app.Name,
                    Id = app.PackageId!,
                    CurrentVersion = app.Version,
                    AvailableVersion = latest,
                    Source = Id
                };
                configure?.Invoke(item);
                pending.Add(item);
            }
            finally
            {
                gate.Release();
            }
        })).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();
        if (unanswered == apps.Count) return FailedCheck($"No {packagesLabel} could be looked up on {registryLabel}.");

        result.PendingUpdates.AddRange(pending.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase));
        if (unanswered > 0)
        {
            result.Note = $"{unanswered} of {apps.Count} {packagesLabel} could not be looked up on {registryLabel}.";
            RunContext.Current?.Check?.Partly(result.Note);
        }

        return result;
    }
}
