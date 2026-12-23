using System.Globalization;
using LocalGuard.Core.Advisories.Feed;

namespace LocalGuard.FeedBuilder;

/// <summary>One entry of <c>data/advisories/support.json</c>: where the end of fixes for an app is written down.</summary>
public sealed class SupportSource
{
    /// <summary>The id of an app in <c>products.json</c> or <c>products-found.json</c>.</summary>
    public string Product { get; set; } = string.Empty;

    /// <summary>The app's name at endoflife.date. Null when the date below was written by hand.</summary>
    public string? Source { get; set; }

    /// <summary>Set when one line there, such as Office "2016", is a whole app here.</summary>
    public string? Line { get; set; }

    /// <summary>Lines that would be wrong for people at home, for example because fixes are still free for them.</summary>
    public List<string> LeaveOut { get; set; } = [];

    /// <summary>For apps that are over: the last day, or null when the maker's own statements differ.</summary>
    public DateOnly? EndedOn { get; set; }

    /// <summary>The page that says so.</summary>
    public string? Page { get; set; }
    public string? Advice { get; set; }
}

public sealed class EndOfLifeFile
{
    public List<EndOfLifeProduct> Result { get; set; } = [];
}

public sealed class EndOfLifeProduct
{
    public string Name { get; set; } = string.Empty;
    public List<EndOfLifeRelease> Releases { get; set; } = [];
}

public sealed class EndOfLifeRelease
{
    public string Name { get; set; } = string.Empty;
    public bool IsLts { get; set; }
    public bool IsEol { get; set; }
    public DateOnly? EolFrom { get; set; }
}

/// <summary>Adds the end dates from endoflife.date (MIT) and from our own list to the apps.</summary>
public static class SupportReader
{
    /// <summary>Returns the reasons not to publish: a date that silently disappears would look like a supported app.</summary>
    public static List<string> Add(HoleFeed feed, IEnumerable<SupportSource> sources, EndOfLifeFile dates)
    {
        ArgumentNullException.ThrowIfNull(feed);
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(dates);

        var problems = new List<string>();
        foreach (var source in sources)
        {
            var lines = source.Source is null ? [new SupportLine { EndsOn = source.EndedOn, HasEnded = true }] : ReadLines(source, dates);
            if (feed.Products.Find(p => p.Id == source.Product) is not { } product) problems.Add($"support.json names the unknown app {source.Product}.");
            else if (lines.Count == 0) problems.Add($"There are no end dates for {source.Product}.");
            else product.Support = new SupportInfo { Source = source.Source is null ? source.Page! : $"endoflife.date/{source.Source}", Advice = source.Advice, Lines = lines };
        }

        return problems;
    }

    private static List<SupportLine> ReadLines(SupportSource source, EndOfLifeFile dates)
    {
        var releases = dates.Result.Find(p => p.Name == source.Source)?.Releases ?? [];
        return source.Line is { } wanted
            ? [.. releases.Where(r => r.Name == wanted).Select(r => ToLine(r, string.Empty))]
            : [.. releases.Where(r => IsVersion(r.Name) && !source.LeaveOut.Contains(r.Name, StringComparer.Ordinal)).Select(r => ToLine(r, r.Name))];
    }

    private static SupportLine ToLine(EndOfLifeRelease release, string line) =>
        new() { Line = line, EndsOn = release.EolFrom, HasEnded = release.IsEol, IsLongTerm = release.IsLts };

    private static bool IsVersion(string name) => Array.TrueForAll(name.Split('.'), p => int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out _));
}
