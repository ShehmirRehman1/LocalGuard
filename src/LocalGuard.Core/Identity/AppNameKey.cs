using System.Globalization;
using System.Text;

namespace LocalGuard.Core.Identity;

/// <summary>Writes app and maker names in one plain form, so that "Example Tools, Inc." and "example_tools" are the same.</summary>
public static class AppNameKey
{
    // The legal form and the words NVD adds to a maker say nothing about who it is
    private static readonly string[] MakerEndings =
    [
        "corporation", "foundation", "software", "company", "project", "limited", "gmbh", "corp", "team", "inc", "llc", "ltd", "sro", "co", "ab", "ag", "bv", "sa"
    ];

    public static string Of(string? name)
    {
        var key = new StringBuilder();
        foreach (var c in (name ?? string.Empty).Normalize(NormalizationForm.FormKC))
        {
            // C++ and C# would otherwise both become "c"
            if (char.IsLetterOrDigit(c) || c is '+' or '#') key.Append(char.ToLower(c, CultureInfo.InvariantCulture));
        }

        return key.ToString();
    }

    public static string OfMaker(string? maker)
    {
        var key = Of(maker);
        var ending = Array.Find(MakerEndings, e => key.Length > e.Length + 2 && key.EndsWith(e, StringComparison.Ordinal));
        return ending is null ? key : key[..^ending.Length];
    }
}
