using Avalonia.Media;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Reports;

namespace LocalGuard.App.Pages;

/// <param name="Where">The part of the app it belongs to.</param>
/// <param name="About">More words that find it, but later than its name.</param>
public sealed record SearchResult(PageIcon Icon, string Title, string Where, Action Open, string About = "")
{
    /// <summary>Read when the result is shown, so a search through many apps reads only a few pictures.</summary>
    public Func<IImage>? ReadPicture { get; init; }
    public IImage? Picture => ReadPicture?.Invoke();
}

/// <summary>Finds problems, apps, protections, pages and buttons by their names. The guide knows all pages and buttons, so none can be missing here.</summary>
public static class SearchIndex
{
    private const int Most = 7;

    private const string Problem = "Problem";

    // Shorter words are in nearly every explanation
    private const int LongEnoughForExplanations = 4;

    /// <summary>Shown before anything is typed.</summary>
    private static readonly string[] Suggested = [ButtonNames.ScanPc, TabNames.BigFiles, ButtonNames.CreateRestorePoint, ButtonNames.CopyReport, TabNames.Checks];

    public static IEnumerable<SearchResult> Find(string text, IEnumerable<TodoItem> problems, IEnumerable<Thing> things, Action<string> open, Action scan)
    {
        var words = Plain(text.Trim());
        var places = AppGuide.Screens.Select(s => new SearchResult(IconOf(s.Name), s.Name, string.Empty, () => open(PathOf(s, null))))
            .Concat(AppGuide.Screens.SelectMany(s => s.Tabs.Select(t => new SearchResult(IconOf(s.Name), t.Name, s.Name, () => open(PathOf(s, t.Name))))))
            .Concat(AppGuide.Entries.Where(e => e.Button != ButtonNames.SearchEverything).Select(e => new SearchResult(IconOf(e.Screen), e.Button, e.Place, e.Button == ButtonNames.ScanPc ? scan : () => open(AppGuide.PathTo(e.Id)), e.Purpose)));
        if (words.Length == 0) return Suggested.Select(name => places.First(r => r.Title == name));

        return problems.Select(p => new SearchResult(HomePages.IconOf(p.Icon), p.Title, Problem, () => open(HomePages.PathOf(p))))
            .Concat(things.Where(t => RankOf(t.Name, string.Empty, words) is not null).Select(t => new SearchResult(t.Icon, t.Name, t.Where, () => open(t.Path)) { ReadPicture = t.Picture }))
            .Concat(places)
            .Select(r => (Result: r, Rank: RankOf(r.Title, r.About, words)))
            .Where(r => r.Rank is not null)
            .OrderBy(r => r is { Rank: 1, Result.Where: Problem } ? 0 : r.Rank) // a problem matters more than the page of the same name
            .Select(r => r.Result)
            .DistinctBy(r => (r.Title, r.Where))
            .Take(Most);
    }

    /// <summary>0 is best. Null does not fit at all.</summary>
    private static int? RankOf(string name, string about, string words) =>
        Plain(name) is var plain && plain.StartsWith(words, StringComparison.OrdinalIgnoreCase) ? 0
        : plain.Contains($" {words}", StringComparison.OrdinalIgnoreCase) ? 1
        : plain.Contains(words, StringComparison.OrdinalIgnoreCase) ? 2
        : words.Length >= LongEnoughForExplanations && Plain(about).Contains(words, StringComparison.OrdinalIgnoreCase) ? 3
        : null;

    /// <summary>Many people leave the hyphen of "Wi-Fi" or "add-on" out.</summary>
    private static string Plain(string text) => text.Replace("-", string.Empty, StringComparison.Ordinal);

    private static string PathOf(GuideScreen screen, string? tab) => screen.Tabs.FirstOrDefault(t => t.Name == tab) is { } found ? $"{screen.Key}/{found.Key}" : screen.Key;

    private static PageIcon IconOf(string screen) => screen switch
    {
        ScreenNames.Home => PageIcon.Checks,
        ScreenNames.Updates => PageIcon.Update,
        ScreenNames.Security => PageIcon.Shield,
        ScreenNames.Network => PageIcon.Network,
        ScreenNames.Apps => PageIcon.Apps,
        ScreenNames.Storage => PageIcon.Drive,
        ScreenNames.ThisPc => PageIcon.Computer,
        ScreenNames.Activity => PageIcon.Time,
        _ => PageIcon.Settings
    };
}
