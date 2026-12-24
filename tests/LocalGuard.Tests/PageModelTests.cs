using LocalGuard.App.Pages;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The rules of a page that the design depends on, and the way through the pages.</summary>
public sealed class PageModelTests
{
    private static Row Line(string id, string? path = null) => new(id, id) { Path = path };

    private static Page Hub(string title, params Group[] groups) => new() { Kind = PageKind.Hub, Title = title, Groups = groups };

    [Fact]
    public void APage_HasOneMainButton() => Assert.Throws<ArgumentException>(() => new Page
    {
        Kind = PageKind.One, Title = "x", Buttons = [new PageButton("Clean", () => { }), new PageButton("Delete", () => { }, ButtonRole.Danger)]
    });

    [Fact]
    public void AGroup_HasRowsWithDifferentIds()
    {
        Assert.Throws<ArgumentException>(() => new Group("Empty", []));
        Assert.Throws<ArgumentException>(() => new Group("Twice", [Line("a"), Line("a")]));
    }

    [Theory]
    [InlineData(3, 3, false)]
    [InlineData(4, 4, false)] // one hidden row is no reason for a click
    [InlineData(5, 3, true)]
    public void ALongGroup_ShowsTheFirstRowsUntilAskedForMore(int rows, int visible, bool hasMore)
    {
        var group = new Group("Files", Enumerable.Range(0, rows).Select(i => Line($"{i}"))) { Most = 3 };
        Assert.Equal((visible, hasMore), (group.Visible.Count(), group.HasMore));
        group.ShowMoreCommand.Execute(null);
        Assert.Equal((rows, false), (group.Visible.Count(), group.HasMore));
    }

    [Fact]
    public void AChoice_IsOneOfItsAnswers_AndIgnoresAClosingList()
    {
        Assert.Throws<ArgumentException>(() => new ChoiceRow("day", "Day", ["Sunday"], "Someday", _ => { }));
        var chosen = new List<string>();
        var row = new ChoiceRow("day", "Day", ["Sunday", "Monday"], "Sunday", chosen.Add) { Chosen = "Monday" };
        row.Chosen = null!;
        Assert.Equal(["Monday"], chosen);
    }

    [Fact]
    public void Home_IsCalm_OnlyWithoutProblems()
    {
        Page Home(Tone sign) => new() { Kind = PageKind.Home, Title = "x", Groups = [new Group("x", [Line("a")]) { Sign = sign }] };
        Assert.True(Home(Tone.Quiet).IsCalm);
        Assert.False(Home(Tone.Wait).IsCalm);
        Assert.False(Home(Tone.Later).IsCalm);
        Assert.False(Home(Tone.Bad).IsCalm);
    }

    [Fact]
    public void Back_ReturnsToTheSamePlace_WithTheSameGroupsOpen()
    {
        var pages = new PageNavigator([new Source()]);
        pages.OpenRoot("updates");
        pages.Current!.Groups[0].ShowMoreCommand.Execute(null);
        pages.Offset = 240;
        pages.OpenRowCommand.Execute(pages.Current.Groups[0].Visible.ElementAt(4));
        Assert.Equal(("updates/4", "updates", "Updates", 0d), (pages.Path, pages.Root, pages.BackText, pages.Offset));

        pages.BackCommand.Execute(null);
        Assert.Equal(("updates", 240d, true, false), (pages.Path, pages.Offset, pages.Current.Groups[0].IsOpen, pages.CanGoBack));
        Assert.False(pages.BackCommand.CanExecute(null));
    }

    [Fact]
    public void TheSideMenu_StartsANewWay()
    {
        var pages = new PageNavigator([new Source()]);
        pages.OpenRoot("updates");
        pages.Open("updates/1");
        pages.OpenRoot("apps");
        Assert.Equal(("apps", "apps", false), (pages.Path, pages.Root, pages.CanGoBack));
    }

    [Fact]
    public void ARefresh_LeavesAPageAlone_ThatWouldLookTheSame()
    {
        var source = new Source();
        var pages = new PageNavigator([source]);
        pages.OpenRoot("updates");
        var before = pages.Current;
        source.Raise();
        Assert.Same(before, pages.Current);

        pages.Offset = 100;
        source.Value = "New";
        Assert.NotSame(before, pages.Current);
        Assert.Equal(100, pages.Offset);
    }

    [Fact]
    public void AnUnknownPage_IsAnError_AndTheOpenPageStays()
    {
        var pages = new PageNavigator([new Source()]);
        pages.OpenRoot("updates");
        Assert.Throws<ArgumentException>(() => pages.Open("nowhere"));
        Assert.Throws<ArgumentException>(() => pages.OpenRoot("nowhere"));
        Assert.Equal("updates", pages.Path);
    }

    private sealed class Source : IPageSource
    {
        private string _value = "Old";

        public event EventHandler? Changed;

        public string Value
        {
            get => _value;
            set { _value = value; Raise(); }
        }

        public void Raise() => Changed?.Invoke(this, EventArgs.Empty);

        public Page? Build(string path) => path.StartsWith("nowhere", StringComparison.Ordinal) ? null
            : Hub(path, new Group("All", Enumerable.Range(0, 9).Select(i => new Row($"{i}", $"{i}") { Path = $"{path}/{i}", Value = Value })) { Most = 3 });
    }
}
