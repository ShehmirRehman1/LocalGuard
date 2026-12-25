using System.Text.RegularExpressions;

namespace LocalGuard.Core.Updates;

/// <summary>One point of release notes.</summary>
public sealed record NewsLine(string Text, bool IsHeading);

/// <summary>Makes short points out of release notes. Makers write them for each other, with numbers of tickets, names and marks.</summary>
public static partial class NewsLines
{
    private const int Longest = 130;

    public static IReadOnlyList<NewsLine> Of(string? notes)
    {
        List<NewsLine> lines = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var isAboutPeople = false;
        var all = (notes ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var hasPoints = all.Any(l => Point().IsMatch(l));
        foreach (var raw in all)
        {
            var isPoint = Point().IsMatch(raw);
            var text = Plain(raw);
            var isHeading = !isPoint && (raw.StartsWith('#') || BoldLine().IsMatch(raw) || (text.Length <= 60 && (text.EndsWith(':') || (hasPoints && !raw.EndsWith('.')))));
            if (isHeading) isAboutPeople = text.Contains("contributor", StringComparison.OrdinalIgnoreCase);
            if (isAboutPeople || !text.Any(char.IsLetter) || text.StartsWith("Full Changelog", StringComparison.OrdinalIgnoreCase) || (isHeading && OnlyAVersion().IsMatch(text))) continue;
            if (isHeading) AddHeading(lines, text.TrimEnd(':', ' '));
            else if (seen.Add(text)) lines.Add(new NewsLine(Short(text), false));
        }

        if (lines is [.., { IsHeading: true }]) lines.RemoveAt(lines.Count - 1);
        return lines;
    }

    // A heading with nothing below it says nothing
    private static void AddHeading(List<NewsLine> lines, string text)
    {
        if (lines is [.., { IsHeading: true }]) lines.RemoveAt(lines.Count - 1);
        lines.Add(new NewsLine(text, true));
    }

    private static string Plain(string line)
    {
        var text = Point().Replace(line.TrimStart('#', ' '), string.Empty);
        text = Picture().Replace(text, string.Empty);
        text = Link().Replace(text, "$1");
        text = Tag().Replace(text, string.Empty);
        text = Author().Replace(text, string.Empty);
        text = Address().Replace(text, string.Empty);
        text = Ticket().Replace(text, string.Empty);
        text = CommitKind().Replace(text, string.Empty);
        text = text.Replace("**", string.Empty, StringComparison.Ordinal).Replace("__", string.Empty, StringComparison.Ordinal).Replace("`", string.Empty, StringComparison.Ordinal);
        text = Spaces().Replace(text, " ").Trim(' ', '-', ',').TrimEnd('.');
        return text.Length > 0 && char.IsLower(text[0]) && !text.Split(' ')[0].Any(c => char.IsUpper(c) || c is '.' or '_' or '/') ? char.ToUpperInvariant(text[0]) + text[1..] : text;
    }

    /// <summary>The first sentence, or as many words as fit. The page of the maker has the rest.</summary>
    private static string Short(string text)
    {
        if (text.Length <= Longest) return text;
        var end = text.IndexOf(". ", StringComparison.Ordinal);
        if (end is > 20 and <= Longest) return text[..end];
        var cut = text.LastIndexOf(' ', Longest);
        return $"{text[..(cut > 0 ? cut : Longest)].TrimEnd(',', ';', ' ')}…";
    }

    private const RegexOptions Usual = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    [GeneratedRegex(@"^\s*([-*•+–]|\d{1,2}[.)])\s+", Usual, 500)]
    private static partial Regex Point();

    [GeneratedRegex(@"^\*\*[^*]+\*\*:?$", Usual, 500)]
    private static partial Regex BoldLine();

    [GeneratedRegex(@"^(version|release|changes in|what's new in|v)?[\s\w.-]{0,30}?v?\d+(\.\d+)+[\s\w().,/-]{0,30}$", Usual, 500)]
    private static partial Regex OnlyAVersion();

    [GeneratedRegex(@"!\[[^\]]*\]\([^)]*\)", Usual, 500)]
    private static partial Regex Picture();

    [GeneratedRegex(@"\[([^\]]+)\]\([^)]*\)", Usual, 500)]
    private static partial Regex Link();

    [GeneratedRegex(@"</?[a-z][^>]{0,200}>", Usual, 500)]
    private static partial Regex Tag();

    [GeneratedRegex(@"\s+by\s+@[\w\[\]-]+(\s+in\s+\S+)?|\s*\(?@[\w-]+\)?$", Usual, 500)]
    private static partial Regex Author();

    [GeneratedRegex(@"\s*(\bin\s+|\bsee\s+)?\(?https?://\S+", Usual, 500)]
    private static partial Regex Address();

    [GeneratedRegex(@"\s*[(\[](\s*(fix(es)?|close[sd]?|see|gh|pr|issue)?\s*[\w./-]*#\d+[,;\s]*)+[)\]]|\s+#\d+$|^#\d+:?\s*|^[0-9a-f]{7,40}:?\s+", Usual, 500)]
    private static partial Regex Ticket();

    [GeneratedRegex(@"^(feat|fix|chore|docs|perf|refactor|build|ci|test|style)(\([^)]*\))?!?:\s+", Usual, 500)]
    private static partial Regex CommitKind();

    [GeneratedRegex(@"\s{2,}", Usual, 500)]
    private static partial Regex Spaces();
}
