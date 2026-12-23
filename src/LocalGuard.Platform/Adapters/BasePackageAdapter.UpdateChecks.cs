using System.Collections.Concurrent;
using System.Text.Json;
using LocalGuard.Core.Abstractions;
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
        return ok ? null : $"{tool} reported an error (exit code {res.ExitCode}).";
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
            return $"{tool} returned output that could not be read.";
        }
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

    /// <summary>Compares installed packages with an online registry, for managers without their own "outdated" command.</summary>
    protected async Task<AdapterUpdateCheckResult> CheckAgainstRegistryAsync(
        AdapterDiscoveryResult installed,
        int limit,
        string packagesLabel,
        string registryLabel,
        Func<string, Task<string?>> getLatestVersion,
        Action<PendingUpdateItem>? configure,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(getLatestVersion);
        if (installed.DiscoveryFailed) return FailedCheck(installed.Note ?? $"Installed {packagesLabel} could not be listed.");

        var identified = installed.Applications.Where(a => !string.IsNullOrWhiteSpace(a.PackageId)).ToList();
        var apps = identified.Take(limit).ToList();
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
                var latest = await getLatestVersion(app.PackageId!).ConfigureAwait(false);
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
        var notes = new List<string>();
        if (identified.Count > limit) notes.Add($"Checked first {limit} of {identified.Count} {packagesLabel} against {registryLabel}.");
        if (unanswered > 0) notes.Add($"{unanswered} of {apps.Count} {packagesLabel} could not be looked up on {registryLabel}.");
        if (notes.Count > 0) result.Note = string.Join(" ", notes);
        return result;
    }
}
