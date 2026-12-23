using CommunityToolkit.Mvvm.ComponentModel;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>What happens to apps that are open while they are updated.</summary>
public sealed partial class UpdatesViewModel
{
    [ObservableProperty] private bool _closeOpenApps;

    partial void OnCloseOpenAppsChanged(bool value) => _db.SetCloseOpenAppsForUpdates(value);

    /// <summary>Tells the person which apps are open before they agree, or returns nothing when none is known to be.</summary>
    private async Task<string> DescribeOpenAppsAsync(IReadOnlyList<PendingUpdateItem> updates)
    {
        var open = await _executor.FindOpenAppsAsync(updates);
        if (open.Count == 0) return string.Empty;
        var names = string.Join(", ", open);
        return CloseOpenApps
            ? $" Open right now: {names}. LocalGuard asks each one to close, like pressing X, and opens it again after the updates. Nothing is closed by force: an app that stays open is not updated. Save your work first."
            : $" Open right now: {names}. They stay open, so you may have to close them and open them again to finish.";
    }
}
