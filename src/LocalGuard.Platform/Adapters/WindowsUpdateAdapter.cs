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

                var unidentified = 0;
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

                        if (!Guid.TryParse(updateId, out var updateGuid))
                        {
                            unidentified++;
                            continue;
                        }

                        result.PendingUpdates.Add(new PendingUpdateItem
                        {
                            Name = title,
                            Id = updateGuid.ToString("D"),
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

                if (unidentified > 0)
                {
                    result.Note = $"{unidentified} Windows update(s) have no identifier and can only be installed from Windows Settings.";
                }
            }
            catch (Exception ex)
            {
                Logger.Warn(Id, "Windows Update COM query failed", ex);
                result.CheckFailed = true;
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
        Task.Run<bool?>(() =>
        {
            if (!Guid.TryParse(packageId, out var id)) return null;
            object? sessionObj = null;
            object? searcherObj = null;
            object? resultObj = null;
            object? updatesObj = null;
            try
            {
                var sessionType = Type.GetTypeFromProgID("Microsoft.Update.Session");
                sessionObj = sessionType is null ? null : Activator.CreateInstance(sessionType);
                if (sessionObj is null) return null;
                searcherObj = ((dynamic)sessionObj).CreateUpdateSearcher();
                dynamic searcher = searcherObj!;
                searcher.Online = false; // the local update database already reflects what was just installed
                resultObj = searcher.Search($"UpdateID='{id:D}'");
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
                return installed;
            }
            catch (Exception ex)
            {
                Logger.Warn(Id, "Could not confirm Windows Update install state", ex);
                return null;
            }
            finally
            {
                SafeReleaseCom(updatesObj);
                SafeReleaseCom(resultObj);
                SafeReleaseCom(searcherObj);
                SafeReleaseCom(sessionObj);
            }
        }, ct);

    [SupportedOSPlatform("windows")]
    private static void SafeReleaseCom(object? comObj)
    {
        if (comObj is null || !Marshal.IsComObject(comObj)) return;
        try { _ = Marshal.FinalReleaseComObject(comObj); } catch { /* Best-effort COM RCW release */ }
    }
}
