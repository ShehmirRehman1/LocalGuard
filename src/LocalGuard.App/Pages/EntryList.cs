namespace LocalGuard.App.Pages;

/// <summary>Lists whose entries have a page of their own. The address of a page names its entry. A number would show another one as soon as a new scan finds one more or less.</summary>
internal static class EntryList
{
    /// <param name="keyOf">What stays the same from scan to scan. When two entries share it, the second one gets a number.</param>
    public static List<(string Key, T Item)> Keyed<T>(this IEnumerable<T> all, Func<T, string> keyOf)
    {
        var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        List<(string, T)> result = [];
        foreach (var item in all)
        {
            var key = keyOf(item);
            var count = seen[key] = seen.GetValueOrDefault(key) + 1;
            result.Add((count == 1 ? key : $"{key}#{count}", item));
        }

        return result;
    }

    /// <summary>The page of one entry, or a page that says that it is gone.</summary>
    public static Page PageOf<T>(this List<(string Key, T Item)> all, string key, Func<T, Page> describe) =>
        all.FindIndex(e => e.Key.Equals(key, StringComparison.OrdinalIgnoreCase)) is >= 0 and var at ? describe(all[at].Item) : PageParts.Gone("It is no longer there");
}
