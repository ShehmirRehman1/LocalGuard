using LocalGuard.App.Pages;

namespace LocalGuard.Tests;

internal static class PageCrawler
{
    /// <summary>Follows every row, as a person could, and opens every "Show more".</summary>
    public static Dictionary<string, Page> Crawl(IPageSource source, string root)
    {
        var pages = new Dictionary<string, Page>(StringComparer.Ordinal);
        var open = new Queue<string>([root]);
        while (open.TryDequeue(out var path))
        {
            if (path.Split('/')[0] != root || pages.ContainsKey(path)) continue;
            var page = source.Build(path) ?? throw new InvalidOperationException($"No page is called {path}.");
            pages[path] = page;
            foreach (var group in page.Groups) group.Ask(int.MaxValue);
            foreach (var row in page.Groups.SelectMany(g => g.Visible).Append(page.Hint).OfType<Row>().Where(r => r.Path is not null)) open.Enqueue(row.Path!);
        }

        return pages;
    }

    public static Row? Row(this Page page, string title) => page.Groups.SelectMany(g => g.Visible).FirstOrDefault(r => r.Title == title);

    /// <summary>Turns the switch of a row, as a click does, and waits for the work behind it.</summary>
    public static Task Turn(this Row row)
    {
        var turn = row.Switch ?? throw new InvalidOperationException($"{row.Title} has no switch.");
        turn.IsOn = !turn.IsOn;
        return turn.Turning;
    }

    public static PageButton? Button(this Page page, string text) => page.Buttons.FirstOrDefault(b => b.Text == text);
}
