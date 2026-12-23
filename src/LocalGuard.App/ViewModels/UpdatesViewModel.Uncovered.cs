using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>The apps LocalGuard cannot update, named so that nobody believes they are taken care of.</summary>
public sealed partial class UpdatesViewModel
{
    [ObservableProperty] private string _uncoveredTitle = string.Empty;
    [ObservableProperty] private bool _hasUncoveredApps;

    public ObservableCollection<UncoveredApp> UncoveredApps { get; } = [];

    private void ShowUncovered(UpdateSummary updates)
    {
        // Apps with a known newer version come first, then those nobody knows
        ViewModelHelpers.ReplaceCollection(UncoveredApps, updates.Uncovered
            .Where(a => !updates.FromMakers.Exists(m => m.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(a => a.Reason == UncoveredReason.NewerExists)
            .ThenBy(a => a.Reason == UncoveredReason.UpToDate)
            .ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase));
        HasUncoveredApps = UncoveredApps.Count > 0;
        UncoveredTitle = UncoveredApps.Count == 1 ? "1 app that LocalGuard cannot update" : $"{UncoveredApps.Count} apps that LocalGuard cannot update";
    }
}
