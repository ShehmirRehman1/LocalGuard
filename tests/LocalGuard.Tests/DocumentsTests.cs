using System.Globalization;
using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Documents grow old without a sound. What they say about versions, files, colours and buttons is compared with the code.</summary>
public sealed partial class DocumentsTests
{
    private static readonly string Root = HonestRecordsTests.RepositoryRoot();
    private static readonly string[] Documents = ["README.md", "SECURITY.md", "CONTRIBUTING.md", "AGENTS.md", "THIRD-PARTY-NOTICES.md", "docs/ARCHITECTURE.md", "docs/DESIGN_SYSTEM.md", "docs/ENGINEERING_RULES.md", "docs/FEATURES.md", "docs/HONEST_RECORDS.md", "docs/TRUST_AND_VERIFICATION.md"];

    [Fact]
    public void TheNotices_NameEveryPackageWithItsVersion()
    {
        var packages = Package().Matches(Text("Directory.Packages.props")).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        var named = Notice().Matches(Text("THIRD-PARTY-NOTICES.md")).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
        Assert.NotEmpty(packages);
        Assert.Equal(packages.OrderBy(p => p.Key, StringComparer.Ordinal), named.Where(n => n.Key != ".NET 10 Runtime & BCL").OrderBy(n => n.Key, StringComparer.Ordinal));
    }

    [Fact]
    public void TheDesignDocument_NamesTheRealColours()
    {
        var theme = Text("src/LocalGuard.App/Themes/Tokens.axaml");
        var tokens = Colour().Matches(theme).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.ToUpperInvariant(), StringComparer.Ordinal);
        foreach (Match m in Borrowed().Matches(theme).Where(m => tokens.ContainsKey(m.Groups[2].Value))) tokens[m.Groups[1].Value] = tokens[m.Groups[2].Value];
        foreach (var line in Text("docs/DESIGN_SYSTEM.md").Split('\n').Where(l => l.StartsWith("| ", StringComparison.Ordinal)))
        {
            var cells = line.Split('|', StringSplitOptions.TrimEntries);
            if (cells.Length < 4) continue;
            var (names, values) = (cells[2].Split('/', StringSplitOptions.TrimEntries), cells[3].Split(" / "));
            for (var i = 0; i < names.Length && i < values.Length; i++)
            {
                var (name, value) = (names[i].Trim('`'), values[i].Trim().Trim('`').ToUpperInvariant());
                if (value.StartsWith('#')) Assert.Equal((name, tokens[name]), (name, value));
            }
        }
    }

    [Fact]
    public void EveryFileADocumentNames_Exists()
    {
        var files = Directory.EnumerateFiles(Root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true })
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(f => Path.GetFileName(f)!).ToHashSet(StringComparer.Ordinal);
        var missing = Documents.SelectMany(d => CodeFile().Matches(Text(d)).Select(m => (Document: d, File: m.Groups[1].Value))).Where(f => !files.Contains(f.File)).Distinct().ToList();
        Assert.True(missing.Count == 0, string.Join(Environment.NewLine, missing));
    }

    [Fact]
    public void TheVersionInTheDocuments_IsTheVersionOfTheApp()
    {
        var version = Regex.Match(Text("Directory.Build.props"), "<Version>([^<]+)<", RegexOptions.None, TimeSpan.FromSeconds(1)).Groups[1].Value;
        var others = new[] { "README.md", "SECURITY.md", "docs/TRUST_AND_VERIFICATION.md" }.SelectMany(d => Setup().Matches(Text(d)).Select(m => (d, Version: m.Groups[1].Value))).ToList();
        Assert.NotEmpty(others);
        Assert.All(others, o => Assert.Equal(version, o.Version));
        Assert.Contains($"`{version[..version.LastIndexOf('.')]}.x` | Yes", Text("SECURITY.md"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("docs/TRUST_AND_VERIFICATION.md", "*Update List*", ButtonNames.UpdateSecurityList)]
    [InlineData("docs/HONEST_RECORDS.md", "*Hide my name in reports*", SettingNames.Anonymize)]
    public void TheTrustDocuments_UseTheWordsOnTheButtons(string document, string expected, string onTheButton)
    {
        Assert.Equal(expected, $"*{onTheButton}*");
        Assert.Contains(expected, Text(document), StringComparison.Ordinal);
    }

    [Fact]
    public void TheTrustDocument_CountsItsFilesAndRulesRight()
    {
        var trust = Text("docs/TRUST_AND_VERIFICATION.md");
        var map = trust[..trust.IndexOf("Copy-paste commands", StringComparison.Ordinal)];
        var files = map.Split('\n').Count(l => l.StartsWith("| [`src/", StringComparison.Ordinal));
        Assert.Equal(10, files);
        Assert.Contains("ten files", map, StringComparison.Ordinal);
        Assert.Contains($"**{files.ToString(CultureInfo.InvariantCulture)}** files", Text("README.md"), StringComparison.Ordinal);
        var rules = Regex.Count(trust.Split('\n').First(l => l.Contains("Enforced Error Rules", StringComparison.Ordinal)), "`(?:CA|MA|RS|S)[0-9]+`", RegexOptions.None, TimeSpan.FromSeconds(1));
        Assert.Contains($"**{rules.ToString(CultureInfo.InvariantCulture)} Enforced Error Rules**", trust, StringComparison.Ordinal);
        Assert.Equal(rules, Regex.Count(Text(".editorconfig"), "severity = error", RegexOptions.None, TimeSpan.FromSeconds(1)));
    }

    private static string Text(string path) => File.ReadAllText(Path.Combine(Root, path)).ReplaceLineEndings("\n");

    [GeneratedRegex("PackageVersion Include=\"([^\"]+)\" Version=\"([^\"]+)\"", RegexOptions.None, 1000)]
    private static partial Regex Package();

    [GeneratedRegex(@"^\| `([^`]+)` \| `([0-9][^`]*)` \|", RegexOptions.Multiline, 1000)]
    private static partial Regex Notice();

    [GeneratedRegex("Brush x:Key=\"(Lg\\w+)\" Color=\"\\{StaticResource (Lg\\w+)\\}\"", RegexOptions.None, 1000)]
    private static partial Regex Borrowed();

    [GeneratedRegex("x:Key=\"(Lg\\w+)\"[^#{]*?(#[0-9A-Fa-f]{6})\\b", RegexOptions.None, 1000)]
    private static partial Regex Colour();

    [GeneratedRegex(@"`(?:[\w./]+/)?([A-Z]\w+(?:\.\w+)?\.(?:cs|axaml))`", RegexOptions.None, 1000)]
    private static partial Regex CodeFile();

    [GeneratedRegex(@"LocalGuard-Setup-([0-9]+\.[0-9]+\.[0-9]+)", RegexOptions.None, 1000)]
    private static partial Regex Setup();
}
