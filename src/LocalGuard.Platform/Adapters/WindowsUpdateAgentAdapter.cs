using LocalGuard.Core.Guide;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>Everything Windows Update offers goes through here; each adapter only says which kind of update it handles.</summary>
public abstract partial class WindowsUpdateAgentAdapter(ILocalGuardLogger logger) : BasePackageAdapter(logger)
{
    /// <summary>The Windows Update search, which must match the one the elevated broker runs.</summary>
    protected abstract string Criteria { get; }
    protected abstract BrokerActionId InstallAction { get; }

    /// <summary>Says why nothing can be offered, for example because Windows is set not to. Null when nothing is in the way.</summary>
    protected virtual string? DescribeRestriction() => null;

    // A first search on a slow PC takes minutes. Windows gives no answer at all while it repairs or cleans itself.
    private static readonly TimeSpan AnswerLimit = TimeSpan.FromMinutes(5);
    private const string NoAnswer = "Windows Update did not answer within 5 minutes. Windows may be busy with its own maintenance. Try again later.";

    public override AdapterCapabilities Capabilities =>
        AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade |
        AdapterCapabilities.SmokeVerify | AdapterCapabilities.RequiresElevation;

    public override bool IsSupportedOnCurrentOs() => OperatingSystem.IsWindows();
    public override Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(OperatingSystem.IsWindows());

    public override Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) =>
        Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = OperatingSystem.IsWindows() });

    [SupportedOSPlatform("windows")]
    public override Task<AdapterUpdateCheckResult> CheckOutdatedAsync(
        IReadOnlyList<RunningLockProcess> runningLocks,
        CancellationToken ct)
    {
        return BlockingCall.RunAsync(() =>
        {
            var result = new AdapterUpdateCheckResult { AdapterId = Id, Note = DescribeRestriction() };
            object? sessionObj = null;
            object? searcherObj = null;
            object? searchResObj = null;
            object? updatesCollectionObj = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                if (sessionType is null) return FailedCheck("Windows Update did not answer.");

                sessionObj = Activator.CreateInstance(sessionType);
                if (sessionObj is null) return FailedCheck("Windows Update did not answer.");

                dynamic session = sessionObj;
                searcherObj = session.CreateUpdateSearcher();
                if (searcherObj is null) return FailedCheck("Windows Update did not answer.");
                dynamic searcher = searcherObj;
                searchResObj = searcher.Search(Criteria);
                if (searchResObj is null) return FailedCheck("Windows Update did not answer.");
                dynamic searchRes = searchResObj;
                updatesCollectionObj = searchRes.Updates;
                if (updatesCollectionObj is null) return FailedCheck("Windows Update did not answer.");
                ReadOffers(updatesCollectionObj, result, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Logger.Warn(Id, "Windows Update COM query failed", ex);
                result.CheckFailed = true;
                result.Note = $"Windows Update could not be asked: {ex.Message}";
            }
            finally
            {
                SafeReleaseCom(updatesCollectionObj);
                SafeReleaseCom(searchResObj);
                SafeReleaseCom(searcherObj);
                SafeReleaseCom(sessionObj);
            }

            return result;
        }, AnswerLimit, () => FailedCheck(NoAnswer), ct);
    }

    /// <summary>Windows Update has no field for the version. The title nearly always names it, or else the number of the article about it.</summary>
    private static string VersionFrom(string title)
    {
        var match = VersionInTitleRegex().Match(title);
        return match.Success ? match.Groups["version"].Value : ArticleInTitleRegex().Match(title) is { Success: true } article ? article.Value : "New";
    }

    [GeneratedRegex(@"\((Version )?(?<version>\d+(\.\d+)+)\)", RegexOptions.ExplicitCapture | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex VersionInTitleRegex();

    [GeneratedRegex(@"\bKB\d+\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex ArticleInTitleRegex();

    internal void ReadOffers(dynamic offers, AdapterUpdateCheckResult result, CancellationToken ct)
    {
        var unidentified = 0;
        List<string> waiting = [];
        foreach (dynamic update in offers)
        {
            object? identityObj = null;
            try
            {
                ct.ThrowIfCancellationRequested();
                string title = update.Title ?? "Windows Update";
                string? updateId = null;
                try
                {
                    identityObj = update.Identity;
                    updateId = identityObj is null ? null : ((dynamic)identityObj).UpdateID?.ToString();
                }
                catch (Exception ex) when (ex is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
                {
                    Logger.Warn(Id, $"No identifier for \"{title}\"", ex);
                }

                if ((bool)update.RebootRequired)
                {
                    waiting.Add(title);
                    continue;
                }

                if (!Guid.TryParse(updateId, out var updateGuid))
                {
                    unidentified++;
                    continue;
                }

                result.PendingUpdates.Add(new PendingUpdateItem
                {
                    Name = title,
                    Id = updateGuid.ToString("D"),
                    CurrentVersion = "Not installed",
                    AvailableVersion = VersionFrom(title),
                    Source = Id,
                    RequiresElevation = true,
                    SuggestedBrokerAction = InstallAction,
                    ReleasedUtc = ReadReleaseDate(update)
                });
            }
            finally
            {
                SafeReleaseCom(identityObj);
                SafeReleaseCom(update);
            }
        }

        // Windows keeps offering an update until the restart that completes it
        if (waiting.Count > 0)
        {
            var restart = $"Restart the PC to finish: {string.Join(", ", waiting)}.";
            result.Note = $"{result.Note} {restart}".Trim();
            RunContext.Current?.Check?.Limit(restart);
        }

        if (unidentified > 0)
        {
            var missing = $"{Words.Count(unidentified, "update")} from Windows Update can only be installed in the Settings app of Windows.";
            result.Note = $"{result.Note} {missing}".Trim();
            RunContext.Current?.Check?.Partly(missing);
        }
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        RunSingleBrokerStepAsync(
            broker,
            InstallAction,
            item.Id,
            null,
            $"Install {item.Name}",
            "Windows Update Agent COM installation",
            onOutputLine,
            ct);

    public override Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);

    /// <summary>Asks Windows Update whether this exact update is installed, or installed and waiting for a restart.</summary>
    [SupportedOSPlatform("windows")]
    public override Task<bool?> ConfirmUpdateInstalledAsync(string packageId, CancellationToken ct) =>
        BlockingCall.RunAsync<bool?>(() =>
        {
            if (!Guid.TryParse(packageId, out var id)) return null;
            object? sessionObj = null;
            object? searcherObj = null;
            object? resultObj = null;
            object? updatesObj = null;
            object? historyObj = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                sessionObj = sessionType is null ? null : Activator.CreateInstance(sessionType);
                if (sessionObj is null) return null;
                searcherObj = ((dynamic)sessionObj).CreateUpdateSearcher();
                dynamic searcher = searcherObj!;
                searcher.Online = false; // the local update database already reflects what was just installed
                resultObj = searcher.Search($"UpdateID='{id:D}' or (UpdateID='{id:D}' and DeploymentAction='OptionalInstallation')");
                updatesObj = ((dynamic)resultObj!).Updates;
                bool? installed = null; // stays unknown when Windows Update has no record of this update
                foreach (dynamic update in (dynamic)updatesObj!)
                {
                    try
                    {
                        if ((bool)update.IsInstalled || (bool)update.RebootRequired) return true;
                        installed = false;
                    }
                    finally
                    {
                        SafeReleaseCom(update);
                    }
                }

                return Decide(installed, () =>
                {
                    historyObj = searcher.QueryHistory(0, Math.Min(50, (int)searcher.GetTotalHistoryCount()));
                    return historyObj is null ? null : ReadHistory(historyObj, id, DateTime.UtcNow);
                });
            }
            catch (Exception ex)
            {
                Logger.Warn(Id, "Could not confirm Windows Update install state", ex);
                return null;
            }
            finally
            {
                SafeReleaseCom(historyObj);
                SafeReleaseCom(updatesObj);
                SafeReleaseCom(resultObj);
                SafeReleaseCom(searcherObj);
                SafeReleaseCom(sessionObj);
            }
        }, AnswerLimit, () => null, ct);

    /// <summary>Right after an installation the list can still say "not installed", so then the history counts more.</summary>
    internal static bool? Decide(bool? list, Func<bool?> askHistory) => list == true ? true : askHistory() ?? list;

    /// <summary>Windows Update finds no trace of a driver once it is installed. Its history does, with the newest entry first.</summary>
    internal static bool? ReadHistory(dynamic entries, Guid id, DateTime nowUtc)
    {
        const int installed = 2;
        var longestRun = TimeSpan.FromHours(4); // an older entry belongs to another installation
        bool? answer = null;
        foreach (dynamic entry in entries)
        {
            object identity = entry.UpdateIdentity;
            if (answer is null && Guid.TryParse((string?)((dynamic)identity).UpdateID, out Guid found) && found == id && nowUtc - (DateTime)entry.Date < longestRun) answer = (int)entry.ResultCode == installed;
            SafeReleaseCom(identity);
            SafeReleaseCom(entry);
        }

        return answer;
    }

    private DateTimeOffset? ReadReleaseDate(dynamic update)
    {
        try
        {
            return new DateTimeOffset(DateTime.SpecifyKind((DateTime)update.LastDeploymentChangeTime, DateTimeKind.Utc));
        }
        catch (Exception ex)
        {
            Logger.Info(Id, $"Windows Update gave no release date: {ex.Message}");
            return null;
        }
    }

    private static void SafeReleaseCom(object? comObj)
    {
        if (comObj is null || !OperatingSystem.IsWindows() || !Marshal.IsComObject(comObj)) return;
        try { _ = Marshal.FinalReleaseComObject(comObj); } catch (ArgumentException) { /* Quiet: the object was already released */ }
    }
}
