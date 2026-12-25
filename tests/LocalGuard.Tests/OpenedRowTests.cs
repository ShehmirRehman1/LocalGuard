using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Controls;
using LocalGuard.App.Pages;
using LocalGuard.App.Views;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using Xunit;
using Group = LocalGuard.App.Pages.Group;
using Page = LocalGuard.App.Pages.Page;

namespace LocalGuard.Tests;

/// <summary>What a click on a row gives: the facts at a glance, short points and one place for buttons.</summary>
[Collection(nameof(OpensTheApp))]
public sealed partial class OpenedRowTests
{
    private static Row Link(string id) => new(id, id) { Outside = () => { } };

    [Fact]
    public void WhatAGroupHolds_DecidesHowItLooks()
    {
        Group facts = new(string.Empty, [PageParts.Fact("Installed", "1.0"), PageParts.Fact("New", "2.0")]), pairs = new("Maker", [PageParts.Fact("Name", "Papyrus")]),
            links = new(string.Empty, [Link("a"), Link("b")]), points = new("What is new", [new TextRow("0", "Dark mode")]) { IsPoints = true }, mixed = new(string.Empty, [PageParts.Fact("New", "2.0"), Link("a")]);
        Assert.Equal([(true, false, false, false, false), (false, true, false, false, false), (false, false, true, false, false), (false, false, false, true, false), (false, false, false, false, true)],
            new[] { facts, pairs, links, points, mixed }.Select(g => (g.IsFacts, g.IsPairs, g.IsLinks, g.IsPoints, g.IsRows)));
    }

    /// <summary>Nobody reads a long sentence between two buttons.</summary>
    [Fact]
    public void Sentences_AreShort()
    {
        const int longest = 80;
        Assert.All(ProtectionCatalog.All.Where(p => p.IsExtra), p => Assert.InRange(p.WhatChanges.Length, 0, longest));
        var sources = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src");
        var files = Directory.GetFiles(Path.Combine(sources, "LocalGuard.App", "Pages"), "*.cs").Concat(Directory.GetFiles(Path.Combine(sources, "LocalGuard.Core", "Reports", "Todo"), "*.cs"));
        var tooLong = files.SelectMany(f => File.ReadLines(f).Where(l => !l.TrimStart().StartsWith("//", StringComparison.Ordinal)).SelectMany(l => Literal().Matches(l)).SelectMany(m => m.Groups[1].Value.Split(". ")))
            .Where(s => s.Length > longest && char.IsUpper(s[0]) && !s.Contains(" ? ", StringComparison.Ordinal) && !s.Contains("=>", StringComparison.Ordinal));
        Assert.Empty(tooLong);
    }

    [GeneratedRegex("\"([^\"{}]*)\"", RegexOptions.CultureInvariant, 1000)]
    private static partial Regex Literal();

    /// <summary>28 sentences about what is fine hide the one that is not.</summary>
    [Fact]
    public void WhatIsFine_IsOnlyNamed()
    {
        Row plain = new("a", "Windows Firewall") { Note = "It is on." }, turned = new("b", "Safer passwords") { Switch = new RowSwitch(true, () => Task.CompletedTask) };
        Assert.True(new Group("Fine", [plain]) { Sign = Tone.Good }.IsNames);
        Assert.True(new Group("Fine", [plain, turned]) { Sign = Tone.Good }.IsRows);
        Assert.True(new Group("Needs a look", [plain]) { Sign = Tone.Wait }.IsRows); // here the sentence matters
    }

    [Theory]
    [InlineData(@"C:\Program Files\Maker\App\1.2\app.exe", @"C:\…\1.2\app.exe")]
    [InlineData(@"C:\tool\app.exe", @"C:\tool\app.exe")]
    public void ALongPath_KeepsWhatSaysWhereItIs(string path, string expected) => Assert.Equal(expected, App.Converters.Details.ShortPath(path));

    [Fact]
    public void ALongListOfPoints_StartsShort_AlsoInsideARow()
    {
        var row = new Row("a", "Papyrus") { Path = "x" };
        row.Inside = new Page { Kind = PageKind.One, Title = "Papyrus", Groups = [new Group("What is new", [new TextRow("same", "Papyrus"), .. Enumerable.Range(0, 30).Select(i => new TextRow($"{i}", $"Point {i}"))]) { IsPoints = true, First = 8 }] };
        var news = Assert.Single(row.InsideGroups);
        Assert.Equal((true, 8, "Show 22 More"), (news.IsPoints, news.Visible.Count(), news.MoreText));
    }

    [Fact]
    public void AFewShortAnswers_AreSideBySide_AndManyAreAMenu()
    {
        static ChoiceRow Choice(params string[] options) => new("a", "A", options, options[0], _ => { });
        Assert.True(Choice("Always", "Skip this one", "Never").IsShort);
        Assert.False(Choice([.. Enum.GetNames<DayOfWeek>()]).IsShort);
    }

    [Theory]
    [InlineData(900, 4)]
    [InlineData(500, 2)]
    [InlineData(100, 1)] // never none
    public void Columns_AreAsManyAsFit(double width, int expected) => Assert.Equal(expected, new ColumnsPanel { Narrowest = 200, Most = 4, Gap = 20 }.ColumnsIn(width));

    [Fact]
    public Task TextInColumns_IsReadDownwards_AndFactsAcross() => WholeWindowTests.Opened((_, _, _) =>
    {
        Assert.Equal([(0, 0), (0, 30), (220, 0), (220, 30)], Places(isDownFirst: true));
        Assert.Equal([(0, 0), (220, 0), (0, 30), (220, 30)], Places(isDownFirst: false));

        static IEnumerable<(double, double)> Places(bool isDownFirst)
        {
            var panel = new ColumnsPanel { Narrowest = 200, Most = 2, Gap = 20, LineGap = 10, IsDownFirst = isDownFirst };
            for (var i = 0; i < 4; i++) panel.Children.Add(new Border { Height = 20 });
            panel.Measure(new Size(420, double.PositiveInfinity));
            Assert.Equal(50, panel.DesiredSize.Height);
            panel.Arrange(new Rect(0, 0, 420, 50));
            return panel.Children.Select(c => (c.Bounds.X, c.Bounds.Y));
        }
    });

    [Fact]
    public void AnUpdateThatWaits_SaysOnceUntilWhen()
    {
        using var stage = new PageStage();
        stage.Db.SetUpdateWaitDays(3);
        var released = DateTimeOffset.UtcNow.AddDays(-1);
        stage.Show(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Name = "Papyrus", Id = "papyrus", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "2.0", ReleasedUtc = released }] } });
        var row = stage.At("updates").Row("Papyrus")!;
        Assert.Equal($"Waits until {App.Converters.Details.ShortDay(released.AddDays(3))}", row.Value);
        var page = stage.At(row.Path!);
        Assert.Empty(page.Lead);
        Assert.Contains(page.Groups[0].Visible, r => r.Title == "Installs itself from");
    }
}
