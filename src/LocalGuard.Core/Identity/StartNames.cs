using System.Text.RegularExpressions;

namespace LocalGuard.Core.Identity;

/// <summary>Programs that start by themselves often have names for computers, such as "PaperAutoLaunch_0123456789ABCDEF". This makes them readable.</summary>
public static partial class StartNames
{
    /// <summary>Names of two words that people write as one.</summary>
    private static readonly string[] OneWord = ["OneDrive", "OneNote", "PowerShell", "PowerToys", "PowerPoint", "GitHub", "YouTube", "WhatsApp", "TeamViewer", "AnyDesk", "PlayStation", "JetBrains", "LocalGuard"];

    public static string Of(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var shown = InBrackets().Replace(Codes().Replace(Ending().Replace(name.Trim(), string.Empty), string.Empty), string.Empty);
        shown = LongVersion().Replace(shown, string.Empty).Replace('_', ' ').Trim(' ', '-', '.');
        if (!shown.Any(char.IsLetter)) return name;
        if (!shown.Contains(' ', StringComparison.Ordinal))
        {
            shown = NewWord().Replace(shown, " ");
            foreach (var word in OneWord) shown = shown.Replace(NewWord().Replace(word, " "), word, StringComparison.Ordinal);
        }

        return shown.Any(char.IsUpper) ? shown : char.ToUpperInvariant(shown[0]) + shown[1..];
    }

    /// <summary>Microsoft signs programs that belong to drivers of other companies with its own name. Who made them is then not proven.</summary>
    public static bool IsCheckedByMicrosoft(string? publisher) => publisher?.Contains("Hardware Compatibility", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>The company without its legal form. Empty when it is not known who made the program.</summary>
    /// <param name="publisher">The name in the signature.</param>
    public static string MakerOf(string? publisher)
    {
        var maker = InBrackets().Replace(publisher ?? string.Empty, string.Empty).Trim();
        if (IsCheckedByMicrosoft(maker)) return string.Empty;
        maker = LegalForm().Replace(maker, string.Empty);
        if (maker.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase)) return "Microsoft";
        return maker.Contains(' ', StringComparison.Ordinal) && !maker.Any(char.IsLower) ? Letters().Replace(maker, m => m.Value[..1] + m.Value[1..].ToLowerInvariant()) : maker;
    }

    [GeneratedRegex(@"\.(exe|lnk)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Ending();

    [GeneratedRegex(@"[-_ ]*(\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}|S-1-5-21(-\d+)+|(?<=[-_ ])[0-9A-F]{16,})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex Codes();

    /// <summary>The name for computers that Windows adds, or a note such as "Catalog Signed".</summary>
    [GeneratedRegex(@"\s*\([\w. ]{4,}\)$", RegexOptions.CultureInvariant, 500)]
    private static partial Regex InBrackets();

    [GeneratedRegex(@"\d+(\.\d+){3}$", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex LongVersion();

    [GeneratedRegex(@"(?<=[a-z]{2})(?=[A-Z][a-z])|(?<=[A-Z]{2})(?=[A-Z][a-z])|(?<=\w)\.(?=[A-Z])", RegexOptions.CultureInvariant, 500)]
    private static partial Regex NewWord();

    [GeneratedRegex(@"([\s,]+(LLC|Inc|Incorporated|Corp|Corporation|Co|Company|Ltd|Limited|GmbH|AG|AB|BV|B\.V|SA|S\.A|SAS|s\.r\.o|Pty)\.?)+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, 500)]
    private static partial Regex LegalForm();

    [GeneratedRegex(@"\p{L}+", RegexOptions.CultureInvariant, 500)]
    private static partial Regex Letters();
}
