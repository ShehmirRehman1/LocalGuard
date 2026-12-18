using System.Collections.ObjectModel;

namespace LocalGuard.App.ViewModels;

internal static class ViewModelHelpers
{
    public static void ReplaceCollection<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var item in items) target.Add(item);
    }
}
