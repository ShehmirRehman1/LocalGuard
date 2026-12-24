using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The side menu, the search and the way between the parts of the app.</summary>
public sealed class MainWindowTests : IDisposable
{
    private readonly AppTestEnv _env = new();

    private MainViewModel Main => _env.Main;

    public void Dispose() => _env.Dispose();

    [Fact]
    public void TheMenu_HasThePagesOfTheGuide_AndStartsOnHome()
    {
        Assert.Equal(AppGuide.Screens.Select(s => s.Name), Main.MenuTop.Concat(Main.MenuBottom).Select(m => m.Name));
        Assert.Equal(ScreenNames.Home, Assert.Single(Main.Menu, m => m.IsActive).Name);
    }

    [Fact]
    public void EveryMenuEntry_OpensItsPart_AndIsMarked()
    {
        var before = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(new OneThread());
        try
        {
            foreach (var entry in Main.Menu.Reverse())
            {
                entry.Open.Execute(null);
                Assert.Same(entry, Assert.Single(Main.Menu, m => m.IsActive));
            }
        }
        finally { SynchronizationContext.SetSynchronizationContext(before); }
    }

    /// <summary>In the app, whatever was read in the background waits until the thread of the window is free. Without this, the log refreshes the page while the test opens the next one.</summary>
    private sealed class OneThread : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) { /* the thread of this test is never free */ }
    }

    [Fact]
    public void TheCounts_AreTheProblemsOfHome()
    {
        Main.Home.Show(HomePagesTests.Troubled(), null);
        var security = Main.Menu.Single(m => m.Name == ScreenNames.Security);
        Assert.Equal((2, true, "Security, 2 problems"), (security.Count, security.IsUrgent, security.Spoken));
        Assert.Equal(0, Main.Menu.Single(m => m.Name == ScreenNames.Home).Count);

        var busy = UpdatesPagesTests.Busy(_env.Db);
        Main.Home.Show(busy, null);
        Main.Updates.UpdateFromSnapshot(busy); // after Home, as in a real scan
        var updates = Main.Menu.Single(m => m.Name == ScreenNames.Updates);
        Assert.Equal(Main.Updates.Ready().Count, updates.Count); // the same number as in the title of its page
        Assert.Equal($"Updates, {updates.Count} updates", updates.Spoken);
    }

    [Fact]
    public void EverythingInTheGuide_CanBeFound_AndOpened()
    {
        foreach (var entry in AppGuide.Entries.Where(e => e.Button is not (ButtonNames.SearchEverything or ButtonNames.ScanPc)))
        {
            Main.OpenSearchCommand.Execute(null);
            Main.SearchText = entry.Button.TrimEnd('…');
            var found = Main.SearchResults.FirstOrDefault(r => r.Title == entry.Button.TrimEnd('…'));
            Assert.True(found is not null, $"The search does not find {entry.Button}.");
            Main.OpenResultCommand.Execute(found);
            Assert.False(Main.IsSearchOpen);
        }
    }

    [Fact]
    public void TheSearch_OffersSomethingBeforeTyping_AndGoesRoundWithTheArrows()
    {
        Main.OpenSearchCommand.Execute(null);
        Assert.Equal(5, Main.SearchResults.Count);
        Main.MoveResult(-1);
        Assert.Same(Main.SearchResults[^1], Main.SelectedResult);
        Main.MoveResult(1);
        Assert.Same(Main.SearchResults[0], Main.SelectedResult);
        Main.SearchText = "qqqq";
        Assert.Empty(Main.SearchResults);
        Main.MoveResult(1);
    }

    [Fact]
    public void AProblem_IsFoundByItsName()
    {
        Main.Home.Show(HomePagesTests.Troubled(), null);
        Main.OpenSearchCommand.Execute(null);
        Main.SearchText = "firewall";
        Main.OpenResultCommand.Execute(Main.SearchResults[0]);
        Assert.Equal("home/security.firewall", Main.Pages.Path);
        Assert.True(Main.Pages.CanGoBack);
    }

    [Theory]
    [InlineData(1, "Checked just now")]
    [InlineData(5, "Checked 5 minutes ago")]
    [InlineData(70, "Checked 1 hour ago")]
    [InlineData(60 * 26, "Checked 1 day ago")]
    [InlineData(60 * 24 * 9, "Checked 9 days ago")]
    public void TheAgeOfAScan_IsSaidInWords(int minutes, string text)
    {
        var now = new DateTimeOffset(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(text, MainViewModel.CheckedText(now.AddMinutes(-minutes), now));
    }
}
