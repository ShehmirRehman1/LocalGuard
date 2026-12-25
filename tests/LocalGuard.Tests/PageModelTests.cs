using LocalGuard.App.Pages;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The rules of a page that the design depends on, and the way through the pages.</summary>
public sealed class PageModelTests
{
    private static Row Line(string id, string? path = null) => new(id, id) { Path = path, Icon = PageIcon.List };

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

    private static Group Lines(string heading, int count) => new(heading, Enumerable.Range(0, count).Select(i => Line($"{i}")));

    [Fact]
    public void APageThatFits_ShowsEverything()
    {
        var page = Hub("x", Lines("a", 8), Lines("b", 3));
        page.Fit(page.Height);
        Assert.All(page.Groups, g => Assert.False(g.HasMore));
    }

    [Fact]
    public void AListThatPushesOthersAway_IsShortened_ButOnlyAsFarAsNeeded()
    {
        var page = Hub("x", Lines("a", 30), Lines("b", 3));
        page.Fit(1000);
        var shown = page.Groups[0].Visible.Count();
        Assert.True(page.Groups[0].HasMore);
        Assert.InRange(shown, Group.Least + 1, 29);
        Assert.InRange(page.Height, 1000 - 2 * PageSizes.Row, 1000);
        Assert.Equal($"Show {30 - shown} More", page.Groups[0].MoreText);

        page.Fit(200); // too small for anything: a few rows still say what the list is
        Assert.Equal(Group.Least, page.Groups[0].Visible.Count());
    }

    /// <summary>Below the last list there is nothing to push away, so scrolling is easier than a click.</summary>
    [Fact]
    public void TheLastList_IsNotShortened_ExceptOnHome()
    {
        var page = Hub("x", Lines("a", 2), Lines("b", 30));
        page.Fit(700);
        Assert.False(page.Groups[1].HasMore);

        var home = new Page { Kind = PageKind.Home, Title = "x", Groups = [new Group("Can wait", Enumerable.Range(0, 30).Select(i => Line($"{i}"))) { Sign = Tone.Later }] };
        home.Fit(700);
        Assert.True(home.Groups[0].HasMore); // the score beside it stays in sight
    }

    [Fact]
    public void OneHiddenRow_IsNoReasonForAClick()
    {
        var page = Hub("x", Lines("a", Group.Least + 1), Lines("b", 1));
        page.Fit(100);
        Assert.False(page.Groups[0].HasMore);
    }

    [Fact]
    public void WhatWasAskedFor_StaysOpen_WhenTheWindowChanges()
    {
        var page = Hub("x", Lines("a", 30), Lines("b", 3));
        page.Fit(700);
        page.Groups[0].ShowMoreCommand.Execute(null);
        page.Fit(600);
        Assert.Equal((30, false), (page.Groups[0].Visible.Count(), page.Groups[0].HasMore));
    }

    [Fact]
    public void AVeryLongList_ComesInParts()
    {
        var group = Lines("Drivers", 250);
        Assert.Equal((Group.AtOnce, "Show 100 More"), (group.Visible.Count(), group.MoreText));
        group.ShowMoreCommand.Execute(null);
        Assert.Equal((200, "Show 50 More"), (group.Visible.Count(), group.MoreText));
        group.ShowMoreCommand.Execute(null);
        Assert.Equal((250, false), (group.Visible.Count(), group.HasMore));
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

    private static Row First(PageNavigator pages) => pages.Current!.Groups[0].Visible.First();

    /// <summary>A page for every little thing makes a person walk back and forth.</summary>
    [Fact]
    public void ARowAboutOneThing_OpensWhereItIs_AndClosesAgain()
    {
        var pages = new PageNavigator([new Things()]);
        pages.OpenRoot("hub");
        Assert.True(First(pages).OpensHere);
        pages.OpenRowCommand.Execute(First(pages));
        Assert.Equal(("hub", "About a"), (pages.Path, First(pages).Inside?.Lead));

        pages.OpenRowCommand.Execute(First(pages));
        Assert.Null(First(pages).Inside);
    }

    [Fact]
    public void ARowThatLeadsToAList_OpensThePage()
    {
        var pages = new PageNavigator([new Things()]);
        pages.OpenRoot("hub");
        var list = pages.Current!.Groups[0].Visible.Last();
        Assert.False(list.OpensHere);
        pages.OpenRowCommand.Execute(list);
        Assert.Equal("list", pages.Path);
    }

    [Fact]
    public void WhatIsOpen_StaysOpen_WhenThePageIsDescribedAgain_AndAfterBack()
    {
        var things = new Things();
        var pages = new PageNavigator([things]);
        pages.OpenRoot("hub");
        pages.OpenRowCommand.Execute(First(pages));
        things.About = "News about ";
        Assert.Equal("News about a", First(pages).Inside?.Lead);

        pages.Open("list");
        pages.BackCommand.Execute(null);
        Assert.Equal("News about a", First(pages).Inside?.Lead);
    }

    [Fact]
    public void ARowInsideARow_OpensToo()
    {
        var pages = new PageNavigator([new Things()]);
        pages.OpenRoot("hub");
        pages.OpenRowCommand.Execute(First(pages));
        pages.OpenRowCommand.Execute(First(pages).Inside!.Groups[0].Visible.First());
        Assert.Equal(("hub", "About b"), (pages.Path, First(pages).Inside!.Groups[0].Visible.First().Inside?.Lead));
    }

    /// <summary>"None" already says it. A click that only says it again wastes a click.</summary>
    [Fact]
    public void ARowWithNothingBehindIt_CannotBeOpened()
    {
        var pages = new PageNavigator([new Things()]);
        pages.OpenRoot("nothing");
        Assert.Equal((false, false, false), (First(pages).CanOpen, First(pages).OpensHere, First(pages).ShowsArrow));
        pages.OpenRowCommand.Execute(First(pages));
        Assert.Equal(("nothing", false), (pages.Path, First(pages).IsOpen));
    }

    /// <summary>The arrow stands before the name. A fact goes below the name and every button stands at the right edge, open or not.</summary>
    [Fact]
    public void ARowThatUnfolds_KeepsItsButtonsAtTheEdge()
    {
        var pages = new PageNavigator([new Things()]);
        pages.OpenRoot("hub");
        var row = First(pages);
        Assert.NotNull(row.Button);
        Assert.Equal((true, false), (row.HasFoldColumn, row.HasValueBeside));
        Assert.Equal([row.Button.Text], row.EdgeButtons.Select(b => b.Text));
        pages.OpenRowCommand.Execute(row);
        Assert.Equal(["Skip", row.Button.Text], row.EdgeButtons.Select(b => b.Text));
        Assert.False(row.HasLastButtons);
    }

    /// <summary>A click costs attention. It is not there to read the same words again.</summary>
    [Fact]
    public void WhatTheRowAlreadySays_IsNotRepeatedInside()
    {
        var row = new Row("a", "Papyrus") { Value = "1.0 → 2.0", Note = "Couldn't check" };
        row.Inside = new Page
        {
            Kind = PageKind.One, Title = "Papyrus", Lead = "Couldn't check.",
            Groups = [new Group("Versions", [PageParts.Fact("Installed", "1.0"), PageParts.Fact("New", "2.0")]), new Group("More", [PageParts.Fact("New", "2.0"), PageParts.Fact("Maker", "Papyrus Ltd")])]
        };
        Assert.Empty(row.InsideLead);
        Assert.Equal(["Maker"], row.InsideGroups.SelectMany(g => g.Visible).Select(r => r.Title));
    }

    /// <summary>A switch turns something, an arrow opens something. One row never does both.</summary>
    [Fact]
    public void ASwitch_NeverAlsoOpensSomething() =>
        Assert.Throws<ArgumentException>(() => new Group("x", [new Row("a", "A") { Switch = new RowSwitch(true, () => Task.CompletedTask), Path = "a" }]));

    [Fact]
    public void Back_ReturnsToTheSamePlace_WithTheSameGroupsOpen()
    {
        var pages = new PageNavigator([new Source()]) { Room = 300 };
        pages.OpenRoot("updates");
        pages.Current!.Groups[0].ShowMoreCommand.Execute(null);
        pages.Offset = 240;
        pages.OpenRowCommand.Execute(pages.Current.Groups[0].Visible.ElementAt(4));
        Assert.Equal(("updates/4", "updates", "Updates", 0d), (pages.Path, pages.Root, pages.BackText, pages.Offset));

        pages.BackCommand.Execute(null);
        Assert.Equal(("updates", 240d, false, false), (pages.Path, pages.Offset, pages.Current.Groups[0].HasMore, pages.CanGoBack));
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

    private sealed class Things : IPageSource
    {
        private string _about = "About ";

        public event EventHandler? Changed;

        public string About
        {
            get => _about;
            set { _about = value; Changed?.Invoke(this, EventArgs.Empty); }
        }

        public Page? Build(string path) => path switch
        {
            "hub" => Hub("Hub", new Group("All", [new Row("a", "a") { Path = "a", Button = new RowButton("Update", () => Task.CompletedTask) }, Line("list", "list")])),
            "nothing" => Hub("Nothing", new Group("All", [new Row("old", "Leftovers") { Value = "None", Path = "empty" }])),
            "empty" => new Page { Kind = PageKind.One, Title = "Nothing left behind" },
            "list" => Hub("List", new Group("All", [Line("a", "a")])),
            _ => new Page
            {
                Kind = PageKind.One, Title = path, Lead = About + path, Groups = [new Group("More", [Line("b", "b")])],
                Buttons = [new PageButton("Skip", () => { }, ButtonRole.Second), new PageButton("Update", () => { })]
            }
        };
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
            : Hub(path, new Group("All", Enumerable.Range(0, 9).Select(i => new Row($"{i}", $"{i}") { Path = $"{path}/{i}", Value = Value })), new Group("Below", [Line("below")]));
    }
}
