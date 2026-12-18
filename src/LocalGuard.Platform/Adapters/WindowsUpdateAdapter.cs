using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Adapters;

public sealed class WindowsUpdateAdapter : BasePackageAdapter
{
    public WindowsUpdateAdapter(ILocalGuardLogger logger) : base(logger) { }

    public override string Id => "WindowsUpdate";
    public override string DisplayName => "Windows Update";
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
        return Task.Run(() =>
        {
            var result = new AdapterUpdateCheckResult { AdapterId = Id };
            object? sessionObj = null;
            object? searcherObj = null;
            object? searchResObj = null;
            object? updatesCollectionObj = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                if (sessionType is null) return result;

                sessionObj = Activator.CreateInstance(sessionType);
                if (sessionObj is null) return result;

                dynamic session = sessionObj;
                searcherObj = session.CreateUpdateSearcher();
                if (searcherObj is null) return result;
                dynamic searcher = searcherObj;
                searchResObj = searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0");
                if (searchResObj is null) return result;
                dynamic searchRes = searchResObj;
                updatesCollectionObj = searchRes.Updates;
                if (updatesCollectionObj is null) return result;
                dynamic updatesCollection = updatesCollectionObj;

                var idx = 0;
                foreach (dynamic update in updatesCollection)
                {
                    object? identityObj = null;
                    try
                    {
                        if (ct.IsCancellationRequested) break;
                        string title = update.Title ?? "Windows Update";
                        string? updateId = null;
                        try
                        {
                            identityObj = update.Identity;
                            updateId = identityObj is null ? null : ((dynamic)identityObj).UpdateID?.ToString();
                        }
                        catch
                        {
                            updateId = null;
                        }

                        idx++;
                        result.PendingUpdates.Add(new PendingUpdateItem
                        {
                            Name = title,
                            Id = string.IsNullOrWhiteSpace(updateId) ? $"WU-{idx}" : updateId,
                            CurrentVersion = "Installed",
                            AvailableVersion = "Available",
                            Source = "WindowsUpdate",
                            RequiresElevation = true,
                            SuggestedBrokerAction = BrokerActionId.WindowsUpdateInstall
                        });
                    }
                    finally
                    {
                        SafeReleaseCom(identityObj);
                        SafeReleaseCom(update);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Warn(Id, "Windows Update COM query failed", ex);
                result.Note = $"Windows Update check warning: {ex.Message}";
            }
            finally
            {
                SafeReleaseCom(updatesCollectionObj);
                SafeReleaseCom(searchResObj);
                SafeReleaseCom(searcherObj);
                SafeReleaseCom(sessionObj);
            }

            return result;
        }, ct);
    }

    public override Task<AdapterExecutionResult> UpgradeAsync(
        PendingUpdateItem item,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct) =>
        RunSingleBrokerStepAsync(
            broker,
            BrokerActionId.WindowsUpdateInstall,
            null,
            null,
            "Install Windows Updates",
            "Windows Update Agent COM installation",
            onOutputLine,
            ct);

    [SupportedOSPlatform("windows")]
    public override Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) =>
        Task.Run(() =>
        {
            object? session = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                if (sessionType is null) return false;
                session = Activator.CreateInstance(sessionType);
                return session is not null;
            }
            catch
            {
                return false;
            }
            finally
            {
                SafeReleaseCom(session);
            }
        }, ct);

    [SupportedOSPlatform("windows")]
    private static void SafeReleaseCom(object? comObj)
    {
        if (comObj is null || !Marshal.IsComObject(comObj)) return;
        try { _ = Marshal.FinalReleaseComObject(comObj); } catch { /* Best-effort COM RCW release */ }
    }
}
