using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>What happens before and after every update.</summary>
public sealed partial class UpdatesViewModel
{
    public bool RestorePointFirst { get => _db.GetRestorePointFirst(); set => _db.SetRestorePointFirst(value); }

    public bool CloseOpenApps { get => _db.GetCloseOpenAppsForUpdates(); set => _db.SetCloseOpenAppsForUpdates(value); }

    public bool OpenToTest { get => _db.GetOpenToTestAfterUpdates(); set => _db.SetOpenToTestAfterUpdates(value); }

    public bool GoBackWhenBroken { get => _db.GetGoBackWhenBroken(); set => _db.SetGoBackWhenBroken(value); }

    public bool CleanUpAfterwards { get => _db.GetCleanUpAfterUpdates(); set => _db.SetCleanUpAfterUpdates(value); }

    private string DescribeStartCheck() =>
        (OpenToTest ? " Each updated app is opened for a moment to see whether it starts." : string.Empty) +
        (GoBackWhenBroken ? " If an app provably no longer starts, its old version is put back, and Windows may ask for permission again." : string.Empty);

    /// <summary>Tells the person which apps are open before they agree, or returns nothing when none is known to be.</summary>
    internal async Task<string> DescribeOpenAppsAsync(IReadOnlyList<PendingUpdateItem> updates)
    {
        var open = await _executor.FindOpenAppsAsync(updates);
        if (open.Count == 0) return string.Empty;
        var names = string.Join(", ", open);
        return CloseOpenApps
            ? $" Open right now: {names}. LocalGuard asks each one to close, like pressing X or signing out of Windows, and opens it again after the updates. Nothing is closed by force: an app that stays open is not updated. Save your work first."
            : $" Open right now: {names}. They stay open, so you may have to close them and open them again to finish.";
    }
}
