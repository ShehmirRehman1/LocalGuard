using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Texts for people: no "(s)", no words only a programmer knows, and only places that exist.</summary>
public sealed partial class PlainWordsTests
{
    private static readonly string[] Jargon =
    [
        "detected", "workstation", "sinkhole", "blackhole", "shadowed", "pipeline", "third-party", "end of life", "end of support", "servicing", "remediation", "endurance",
        "throttling", "ecosystem", "baseline", "legacy", "elevated", "binaries", "idle", "stale", "reboot", "auto-start", "publisher signature", "0.0.0.0", "in Hardware", "in Recovery", "simultaneously"
    ];

    [GeneratedRegex(@" [a-z-]+\((s|es)\)", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex LazyPlural();

    [GeneratedRegex(@"(^|\s)(""(title|summaryTemplate|recommendation)"":|(Title|PlainSummary|Recommendation|Explanation|LifecycleNote) =|\?\s+\$?""|:\s+\$?"").*", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex FindingText();

    [GeneratedRegex(@"(?<!Windows |Defender )\b(?<screen>Home|Updates|Security|Apps|Storage|This PC|Activity|Settings) (→|>) (?<tab>[A-Z][A-Za-z ]+)", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Place();

    [GeneratedRegex("\"[^\"]*\"", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex Quoted();

    private static IEnumerable<(string File, int Line, string Text)> Lines(string folder)
    {
        var root = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src");
        return Directory.EnumerateFiles(Path.Combine(root, folder), "*", SearchOption.AllDirectories)
            .Where(f => Path.GetExtension(f) is ".cs" or ".axaml" or ".json" && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .SelectMany(f => File.ReadLines(f).Select((text, i) => (Path.GetFileName(f), i + 1, text)));
    }

    [Fact]
    public void NoText_IsTooLazyForAPlural()
    {
        var lazy = Lines(".").Where(l => l.File != "WinGetAdapter.Table.cs" && LazyPlural().IsMatch(l.Text)).Select(l => $"{l.File}:{l.Line}").ToList(); // WinGet itself writes like that
        Assert.True(lazy.Count == 0, string.Join(", ", lazy));
    }

    [Fact]
    public void Findings_NeedNoDictionary()
    {
        var hard = new[] { Path.Combine("LocalGuard.Core", "Rules"), Path.Combine("LocalGuard.Core", "Lifecycle"), Path.Combine("LocalGuard.Core", "Identity") }.SelectMany(Lines)
            .Where(l => FindingText().IsMatch(l.Text) && !l.Text.Contains("TechnicalDetails", StringComparison.Ordinal))
            .Select(l => (l.File, l.Line, Text: string.Join(' ', Quoted().Matches(l.Text).Select(m => m.Value))))
            .SelectMany(l => Jargon.Where(j => l.Text.Contains(j, StringComparison.OrdinalIgnoreCase)).Select(j => $"{l.File}:{l.Line} says '{j}'")).ToList();
        Assert.True(hard.Count == 0, string.Join(Environment.NewLine, hard));
    }

    [Fact]
    public void PlacesNamedInATextOfTheApp_Exist()
    {
        var gone = Lines(".").Where(l => !l.Text.TrimStart().StartsWith("//", StringComparison.Ordinal))
            .SelectMany(l => Place().Matches(l.Text).Select(m => (l.File, l.Line, Screen: m.Groups["screen"].Value, Tab: m.Groups["tab"].Value)))
            .Where(p => !AppGuide.Screens.Any(s => s.Name == p.Screen && s.Tabs.Any(t => p.Tab.StartsWith(t.Name, StringComparison.Ordinal))))
            .Select(p => $"{p.File}:{p.Line} {p.Screen} → {p.Tab}").ToList();
        Assert.True(gone.Count == 0, string.Join(Environment.NewLine, gone));
    }

    [Theory]
    [InlineData(1, "1 match")]
    [InlineData(0, "0 matches")]
    [InlineData(1200, "1,200 matches")]
    public void Count_KnowsBothForms(int count, string expected) => Assert.Equal(expected, Words.Count(count, "match", "matches"));

    /// <summary>The title of a page has one line. Longer names would be drawn smaller than all others.</summary>
    [Fact]
    public void NamesOfProtections_FitOnOneLine()
    {
        var found = Lines("LocalGuard.Core").Concat(Lines("LocalGuard.Platform")).Where(l => l.File.Contains("Protection", StringComparison.Ordinal) || l.File.Contains("Security", StringComparison.Ordinal) || l.File.Contains("Exclusions", StringComparison.Ordinal))
            .Select(l => (l.File, Title: TitleText().Match(l.Text).Groups["title"].Value)).Where(t => t.Title.Length > 0).ToList();
        Assert.True(found.Count > 40, $"Only {found.Count} titles were read.");
        Assert.Empty(found.Where(t => t.Title.Length > 36).Select(t => $"{t.File}: {t.Title}"));
    }

    [GeneratedRegex("Title = \"(?<title>[^\"]+)\"", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, matchTimeoutMilliseconds: 1000)]
    private static partial Regex TitleText();
}
