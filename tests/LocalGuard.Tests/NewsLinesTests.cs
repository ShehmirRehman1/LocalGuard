using LocalGuard.Core.Updates;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Release notes are written by makers for makers. People get short points.</summary>
public sealed class NewsLinesTests
{
    private static string[] Points(string notes) => [.. NewsLines.Of(notes).Where(l => !l.IsHeading).Select(l => l.Text)];

    [Theory]
    [InlineData("- Faster start.", "Faster start")]
    [InlineData("* **Faster** start with `turbo`", "Faster start with turbo")]
    [InlineData("- fix(ui): wrong colors in the list (#1234)", "Wrong colors in the list")]
    [InlineData("* Add dark mode by @someone in https://example.com/pull/12", "Add dark mode")]
    [InlineData("- See [the guide](https://example.com/guide) for more", "See the guide for more")]
    [InlineData("1. First thing", "First thing")]
    [InlineData("- npm.exe is found again", "npm.exe is found again")] // a name keeps its letters
    public void MarksNumbersAndNames_AreLeftOut(string line, string expected) => Assert.Equal([expected], Points(line));

    [Fact]
    public void AHeadingGroupsThePoints_ButNotTheVersionAndNotAnEmptyOne()
    {
        var lines = NewsLines.Of("## 2.0.1\n### New\n- Dark mode\n### Fixed\n### Security\n- A crash\n## Contributors\n- Someone\n");
        Assert.Equal([new NewsLine("New", true), new NewsLine("Dark mode", false), new NewsLine("Security", true), new NewsLine("A crash", false)], lines);
    }

    /// <summary>Many makers write headings as plain lines.</summary>
    [Fact]
    public void AShortLineBetweenPoints_IsAHeading() =>
        Assert.Equal(["#New Features", "Dark mode", "#Bug Fixes", "It did not start", "This one is a whole sentence"],
            NewsLines.Of("New Features\n- Dark mode\nBug Fixes\n- It did not start\nThis one is a whole sentence.\n").Select(l => l.IsHeading ? "#" + l.Text : l.Text));

    [Fact]
    public void TheSamePointTwice_IsThereOnce() => Assert.Equal(["Dark mode"], Points("- Dark mode\n- dark mode (#4)\n"));

    [Fact]
    public void ALongPoint_IsCutAfterASentenceOrAWord()
    {
        Assert.Equal("The first sentence says what is new", Assert.Single(Points("- The first sentence says what is new. " + string.Concat(Enumerable.Repeat("More words follow here. ", 10)))));
        var cut = Assert.Single(Points("- " + string.Concat(Enumerable.Repeat("words ", 60))));
        Assert.EndsWith("words…", cut, StringComparison.Ordinal);
        Assert.InRange(cut.Length, 100, 131);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("## 2.0\n---\n**Full Changelog**: https://example.com/compare/1...2")]
    public void NotesWithoutAPoint_GiveNothing(string? notes) => Assert.Empty(NewsLines.Of(notes));
}
