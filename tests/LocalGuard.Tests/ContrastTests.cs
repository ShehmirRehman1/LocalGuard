using System.Globalization;
using System.Text.RegularExpressions;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Every text can be read. 4.5 to 1 is the limit for text in the rules for accessible design (WCAG AA), 3 to 1 the one for signs.</summary>
public sealed partial class ContrastTests
{
    [GeneratedRegex(@"x:Key=""(?<name>Lg\w+)""(?: Color=""#|>#)(?<color>[0-9A-F]{6})(?=""|<)", RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Named();

    private static readonly Dictionary<string, string> Colors = Named()
        .Matches(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "LocalGuard.App", "Themes", "Tokens.axaml")))
        .ToDictionary(m => m.Groups["name"].Value, m => m.Groups["color"].Value, StringComparer.Ordinal);

    [Theory]
    [InlineData("LgColorTextPrimary")]
    [InlineData("LgColorTextBody")]
    [InlineData("LgColorTextSecondary")]
    [InlineData("LgColorTextMuted")]
    [InlineData("LgColorDanger")]
    [InlineData("LgColorWarning")]
    [InlineData("LgColorSuccess")]
    public void Text_IsReadable_OnEverySurface(string text)
    {
        foreach (var surface in new[] { "LgColorCanvas", "LgColorSidebar", "LgColorCard", "LgColorElevated", "LgBgSheet" })
            Assert.True(Ratio(text, surface) >= 4.5, $"{text} on {surface}: {Ratio(text, surface):0.00}");
    }

    [Theory]
    [InlineData("LgOnMain", "LgMain", 4.5)]
    [InlineData("LgColorTextPrimary", "LgDelete", 4.5)]
    [InlineData("LgColorTextPrimary", "LgDeleteHover", 4.5)]
    [InlineData("LgTextFaint", "LgColorCard", 3)]
    [InlineData("LgFocus", "LgColorCard", 3)]
    public void ButtonsAndSigns_CanBeSeen(string front, string back, double least) => Assert.True(Ratio(front, back) >= least, $"{front} on {back}: {Ratio(front, back):0.00}");

    private static double Ratio(string one, string other)
    {
        var (a, b) = (Light(Colors[one]), Light(Colors[other]));
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    private static double Light(string color)
    {
        double Part(int at) => int.Parse(color.AsSpan(at, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0 is var v && v <= 0.03928 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        return (0.2126 * Part(0)) + (0.7152 * Part(2)) + (0.0722 * Part(4));
    }
}
