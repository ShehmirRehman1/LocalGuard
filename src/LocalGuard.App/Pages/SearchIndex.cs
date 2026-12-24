using LocalGuard.Core.Guide;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <param name="Where">The part of the app it belongs to.</param>
public sealed record SearchResult(PageIcon Icon, string Title, string Where, Action Open);

/// <summary>Finds problems, pages, tabs and buttons by their names. The guide knows them all, so nothing can be missing here.</summary>
public static class SearchIndex
{
    private const int Most = 7;

    /// <summary>Shown before anything is typed.</summary>
    private static readonly string[] Suggested = [ButtonNames.ScanPc, TabNames.BigFiles, ButtonNames.CreateRestorePoint, ButtonNames.CopyAiBrief, TabNames.Checks];

    public static IEnumerable<SearchResult> Find(string text, IEnumerable<TodoItem> problems, Action<string> open, Action scan)
    {
        var words = text.Trim();
        var all = problems.Select(p => new SearchResult(HomePages.IconOf(p), p.Title, "Problem", () => open(HomePages.PathOf(p))))
            .Concat(AppGuide.Screens.Select(s => new SearchResult(IconOf(s.Name), s.Name, string.Empty, () => open(PathOf(s, null)))))
            .Concat(AppGuide.Screens.SelectMany(s => s.Tabs.Select(t => new SearchResult(IconOf(s.Name), t.Name, s.Name, () => open(PathOf(s, t.Name))))))
            .Concat(AppGuide.Entries.Where(e => e.Button != ButtonNames.SearchEverything).Select(e => new SearchResult(IconOf(e.Screen), e.Button.TrimEnd('…'), e.Place, e.Button == ButtonNames.ScanPc ? scan : () => open(PathOf(AppGuide.Screens.First(s => s.Name == e.Screen), e.Tab)))))
            .DistinctBy(r => (r.Title, r.Where));
        return words.Length == 0
            ? Suggested.Select(name => all.First(r => r.Title == name.TrimEnd('…')))
            : all.Where(r => r.Title.Contains(words, StringComparison.OrdinalIgnoreCase)).OrderByDescending(r => r.Title.StartsWith(words, StringComparison.OrdinalIgnoreCase)).Take(Most);
    }

    private static string PathOf(GuideScreen screen, string? tab) => screen.Tabs.FirstOrDefault(t => t.Name == tab) is { } found ? $"{screen.Key}/{found.Key}" : screen.Key;

    private static PageIcon IconOf(string screen) => screen switch
    {
        ScreenNames.Home => PageIcon.Checks,
        ScreenNames.Updates => PageIcon.Update,
        ScreenNames.Security => PageIcon.Shield,
        ScreenNames.Applications => PageIcon.Apps,
        ScreenNames.Hardware => PageIcon.Computer,
        ScreenNames.Cleanup => PageIcon.Repair,
        ScreenNames.Recovery => PageIcon.Restore,
        ScreenNames.Activity => PageIcon.Time,
        _ => PageIcon.Settings
    };
}
