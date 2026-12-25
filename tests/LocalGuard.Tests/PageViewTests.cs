using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Primitives;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LocalGuard.App.Converters;
using LocalGuard.App.Pages;
using LocalGuard.App.Views;
using Xunit;
using Page = LocalGuard.App.Pages.Page;

namespace LocalGuard.Tests;

/// <summary>Draws pages the way a person sees them, and clicks on them.</summary>
[Collection(nameof(OpensTheApp))]
public sealed class PageViewTests
{
    [Fact]
    public Task EveryPicture_IsDrawn() => Shown(_ =>
    {
        Assert.All(Enum.GetValues<PageIcon>(), icon => Assert.IsType<DrawingImage>(Picture(icon)));
        Assert.Equal(5, new[] { Tone.Good, Tone.Later, Tone.Wait, Tone.Bad, Tone.Unknown }.Select(tone => Assert.IsType<DrawingImage>(Picture(tone))).Distinct().Count()); // a clock says "later", which is wrong beside a warning
        Assert.Null(Picture(Tone.Quiet));
    });

    [Fact]
    public Task EveryControl_HasANameForScreenReaders() => Shown(s =>
    {
        foreach (var path in Samples.Paths)
        {
            s.Open(path);
            var nameless = s.Seen<Control>().Where(c => c is Button or ComboBox && c.Focusable && string.IsNullOrEmpty(AutomationProperties.GetName(c)) && c is not Button { Content: string { Length: > 0 } }).ToList();
            Assert.True(nameless.Count == 0, $"{path}: {string.Join(", ", nameless.Select(c => c.GetType().Name + "." + string.Join('.', c.Classes)))}");
        }
    });

    [Fact]
    public Task AClickOnAList_OpensItsPage_AndBackReturns() => Shown(s =>
    {
        s.Open("hub");
        s.Click(s.Named<Button>("Update rules"));
        Assert.Equal("options", s.Pages.Path);
        s.Pages.BackCommand.Execute(null);
        Assert.Equal("hub", s.Pages.Path);
    });

    [Fact]
    public Task AClickOnOneThing_OpensItBelowItsRow() => Shown(s =>
    {
        s.Open("hub");
        var row = s.Named<Button>("Kestrel, 131 to 132");
        var next = s.TopLeft(s.Named<Button>("Papyrus, 3.1 to 3.2")).Y;
        s.Click(row);
        Assert.Equal("hub", s.Pages.Path);
        var lead = s.Seen<TextBlock>().Single(t => t.Text == "A newer version closes 2 vulnerabilities.");
        Assert.InRange(s.TopLeft(lead).Y, s.TopLeft(row).Y + row.Bounds.Height, s.TopLeft(s.Named<Button>("Papyrus, 3.1 to 3.2")).Y);
        s.Click(s.Named<Button>("Kestrel, 131 to 132"));
        Assert.Equal(next, s.TopLeft(s.Named<Button>("Papyrus, 3.1 to 3.2")).Y);
    });

    /// <summary>The theme put a grey box behind the words of our buttons.</summary>
    [Fact]
    public Task ButtonsOfPages_LookOnlyLikeOurs() => Shown(s =>
    {
        s.Open("home");
        var parts = s.Seen<Button>().Where(b => b.Classes.Contains("lg-pill") || b.Classes.Contains("lg-row-button")).SelectMany(b => b.GetVisualDescendants().OfType<ContentPresenter>()).ToList();
        Assert.Equal(3, parts.Count);
        Assert.All(parts, p => Assert.Null(p.Background));
    });

    [Fact]
    public Task AButtonOfARowThatUnfolds_StaysAtItsEdge_AndRunsOnlyItself() => Shown(s =>
    {
        s.Open("home");
        s.SettleWhile(Edge);
        var before = Edge();
        s.Click(s.Named<Button>("Windows Firewall is off"));
        Assert.Equal(before, Edge());
        s.Click(s.Seen<Button>().Single(b => b.Content as string == "Turn On"));
        Assert.Equal(("home", "firewall"), (s.Pages.Path, s.Source.Did));

        double Edge() => s.TopLeft(s.Seen<Button>().Single(b => b.Content as string == "Turn On")).X;
    });

    /// <summary>Signs and highlights reach a little over the edge of the text. The arrows were cut off there.</summary>
    [Theory]
    [InlineData("hub")]
    [InlineData("home")]
    public Task NothingOfARow_IsCutOff(string path) => Shown(s =>
    {
        s.Open(path);
        s.Click(s.Seen<Button>().First(b => b.Classes.Contains("lg-hit") && (b.DataContext as Row)?.OpensHere == true));
        foreach (var part in s.Seen<Control>().Where(c => c.GetType().Name == "LucideIcon" || c.Classes.Contains("lg-hit")).ToList())
        {
            foreach (var edge in part.GetVisualAncestors().OfType<Control>().TakeWhile(c => c is not ScrollViewer).Where(c => c.ClipToBounds))
            {
                var left = part.TranslatePoint(default, edge)!.Value.X;
                Assert.True(left >= -0.5 && left + part.Bounds.Width <= edge.Bounds.Width + 0.5, $"{part.GetType().Name} at {left:0} to {left + part.Bounds.Width:0} is cut off by {edge.GetType().Name}, {edge.Bounds.Width:0} wide");
            }
        }
    });

    /// <summary>Nobody should have to scroll to see what a click gave. The row itself stays in sight too.</summary>
    [Fact]
    public Task WhatWasOpenedFurtherDown_ComesIntoSight() => Shown(s =>
    {
        s.Window.Height = 420;
        s.Open("hub");
        var last = s.Seen<Button>().Last(b => b.Classes.Contains("lg-hit") && (b.DataContext as Row)?.OpensHere == true);
        last.BringIntoView();
        s.Settle();
        var row = (Row)last.DataContext!;
        s.Click(last);
        var inside = s.Seen<ContentControl>().Single(c => c.Classes.Contains("lg-inside") && c.DataContext == row);
        Assert.InRange(s.TopLeft(last).Y, 0, 200);
        Assert.True(s.TopLeft(inside).Y < 300);
    });

    [Fact]
    public Task SwitchesAndTicks_ChangeWithOneClick() => Shown(s =>
    {
        s.Open("options");
        s.Click(s.Named<ToggleButton>("Update by itself"));
        Assert.Equal("auto True", s.Source.Did);
        s.Click(s.Named<ToggleButton>("Browser caches, 2.1 GB"));
        Assert.Equal("cache False", s.Source.Did);
    });

    [Fact]
    public Task ALongName_IsCut_AndPushesNothingOut() => Shown(s =>
    {
        s.Window.Width = 828; // the smallest
        s.Open("hub");
        var name = s.Seen<TextBlock>().Single(t => t.Text?.StartsWith("A very long name", StringComparison.Ordinal) == true);
        Assert.True(name.TextLayout.TextLines[0].HasCollapsed);
        Assert.All(s.Seen<Button>(), b => Assert.InRange(b.TranslatePoint(new Point(b.Bounds.Width, 0), s.Window)!.Value.X, 0, s.Window.Width));
    });

    [Fact]
    public Task TheKeyboard_StaysOnItsRow_WhenThePageIsDescribedAgain() => Shown(s =>
    {
        s.Open("hub");
        s.Named<Button>("Papyrus, 3.1 to 3.2").Focus(NavigationMethod.Tab);
        s.Source.KestrelIsDone = true;
        s.Settle();
        Assert.Equal("Papyrus, 3.1 to 3.2", AutomationProperties.GetName((Control)s.Window.FocusManager!.GetFocusedElement()!));
    });

    /// <summary>A click changes the page, and the marker of the keyboard then appeared in the corner of the row.</summary>
    [Fact]
    public Task AfterAClick_NoRowIsMarkedForTheKeyboard() => Shown(s =>
    {
        s.Open("options");
        s.Click(s.Named<ToggleButton>("Update by itself"));
        s.Source.KestrelIsDone = true;
        s.Settle();
        var focused = (Control)s.Window.FocusManager!.GetFocusedElement()!;
        Assert.Equal("Update by itself", AutomationProperties.GetName(focused)); // the keyboard goes on from here
        Assert.DoesNotContain(":focus-visible", focused.Classes);
    });

    [Fact]
    public Task AfterAKey_TheRowStaysMarked() => Shown(s =>
    {
        s.Open("hub");
        s.Named<Button>("Papyrus, 3.1 to 3.2").Focus(NavigationMethod.Tab);
        s.Source.KestrelIsDone = true;
        s.Settle();
        Assert.Contains(":focus-visible", ((Control)s.Window.FocusManager!.GetFocusedElement()!).Classes);
    });

    /// <summary>In a big window the button stood near the middle, because it followed the list.</summary>
    [Theory]
    [InlineData(828)]
    [InlineData(1168)]
    [InlineData(1650)]
    [InlineData(2300)]
    public Task TheWayBack_IsInTheCorner_HoweverBigTheWindowIs(int width) => Shown(s =>
    {
        s.Window.Width = width;
        s.Open("hub");
        s.Pages.Open("options");
        s.Settle(TimeSpan.FromSeconds(0.4));
        Assert.Equal(32, s.TopLeft(s.Seen<Button>().Single(b => b.Classes.Contains("back"))).X);
    });

    [Fact]
    public Task AListUsesMoreOfABigWindow() => Shown(s =>
    {
        double WidthAt(int window)
        {
            s.Window.Width = window;
            s.Open("hub");
            return s.Seen<Border>().First(b => b.Classes.Contains("lg-panel")).Bounds.Width;
        }

        Assert.Equal(828 - 64, WidthAt(828));
        Assert.InRange(WidthAt(1650), 1000, 1200);
    });

    [Theory]
    [InlineData(1200, false)]
    [InlineData(560, true)]
    public Task ShowMore_IsOnlyThere_WhenThePageDoesNotFit(int height, bool isThere) => Shown(s =>
    {
        s.Window.Height = height;
        s.Open("hub");
        Assert.Equal(isThere, s.Seen<Button>().Any(b => b.Classes.Contains("lg-more")));
        s.Window.Height = 1200; // a window that grows shows the rest by itself
        s.Settle();
        Assert.DoesNotContain(s.Seen<Button>(), b => b.Classes.Contains("lg-more"));
    });

    /// <summary>What fits is counted and not measured, so the count has to be near the truth.</summary>
    [Theory]
    [InlineData("hub")]
    [InlineData("options")]
    [InlineData("hub/kestrel")]
    public Task TheCountedHeight_IsTheDrawnHeight(string path) => Shown(s =>
    {
        s.Window.Height = 1600;
        s.Open(path);
        var drawn = s.Seen<StackPanel>().Single(p => p.Classes.Contains("lg-page")).Bounds.Height;
        Assert.InRange(s.Pages.Current!.Height - drawn, -24, 24);
    });

    [Fact]
    public Task BackAgain_ThePageIsAtTheSameHeight() => Shown(s =>
    {
        s.Window.Height = 400;
        s.Open("hub");
        var scroller = s.Window.GetVisualDescendants().OfType<ScrollViewer>().First();
        scroller.Offset = new Vector(0, 120);
        s.Settle();
        s.Pages.Open("hub/kestrel");
        s.Settle();
        Assert.Equal(0, scroller.Offset.Y);
        s.Pages.BackCommand.Execute(null);
        s.Settle();
        Assert.Equal(120, scroller.Offset.Y);
    });

    [Theory]
    [InlineData("hub", "options", 1168, 900)]
    [InlineData("hub", "options", 828, 680)]
    [InlineData("options", "hub/kestrel", 1168, 900)]
    public Task TheWayBack_HasItsOwnRow_AboveTheTitle(string from, string to, int width, int height) => Shown(s =>
    {
        (s.Window.Width, s.Window.Height) = (width, height);
        s.Open(from);
        s.Pages.Open(to);
        s.Settle(TimeSpan.FromSeconds(0.5));
        var back = s.Seen<Button>().Single(b => b.Classes.Contains("back"));
        var title = s.Seen<TextBlock>().Single(t => t.Classes.Contains("lg-type-hub") || t.Classes.Contains("lg-type-one"));
        s.Window.GetVisualDescendants().OfType<Panel>().Single(p => p.Name == "Body").Classes.Remove("lg-enter"); // this is about places, not about motion
        s.Settle();
        var underBack = s.TopLeft(back).Y + back.Bounds.Height;
        Assert.InRange(s.TopLeft(title).Y - underBack, 24, 400);
        Assert.InRange(s.TopLeft(s.Window.GetVisualDescendants().OfType<ScrollViewer>().First()).Y - underBack, 0, 40); // rows never slide below it
        Assert.Equal(Brush("LgTextPrimary"), back.Foreground); // as easy to read as a title
    });

    [Fact]
    public Task TwoPagesOpenedQuickly_LeaveTheSecondInItsPlace() => Shown(s =>
    {
        if (OperatingSystem.IsMacOS()) return; // without a screen, motion stands still there
        s.Pages.OpenRoot("hub");
        s.Settle(TimeSpan.FromSeconds(0.6));
        var body = s.Window.GetVisualDescendants().OfType<Panel>().Single(p => p.Name == "Body");
        foreach (var pause in new[] { 20, 120 })
        {
            s.Pages.Open("options");
            for (var i = 0; i < 3; i++) s.Tick();
            Thread.Sleep(pause);
            s.Tick();
            s.Pages.Open("hub/kestrel"); // while the first still slides in
            s.Settle(TimeSpan.FromSeconds(0.8));
            Assert.Equal((0d, 1d), (Math.Round((body.RenderTransform?.Value.M31).GetValueOrDefault(), 3), body.Opacity));
        }
    });

    [Fact]
    public Task WhenTheTitleIsScrolledAway_TheRowOfTheWayBackShowsIt() => Shown(s =>
    {
        s.Window.Height = 400;
        s.Open("options");
        s.Pages.Open("hub");
        s.Settle();
        var small = s.Window.GetVisualDescendants().OfType<TextBlock>().Single(t => t.Classes.Contains("lg-bar-title"));
        Assert.Equal(("Updates", 0d), (small.Text, small.Opacity));
        s.Window.GetVisualDescendants().OfType<ScrollViewer>().First().Offset = new Vector(0, 200);
        s.Settle(TimeSpan.FromSeconds(0.5));
        s.SettleWhile(() => small.Opacity);
        Assert.Equal(1, small.Opacity);
        if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is not { Length: > 0 } folder) return;
        using var picture = s.Window.CaptureRenderedFrame();
        picture!.Save(Path.Combine(folder, "scrolled.png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    });

    [Fact]
    public Task TheWayBack_IsAtTheSamePlaceOnEveryPage() => Shown(s =>
    {
        s.Window.Width = 1168;
        s.Open("hub");
        s.Pages.Open("options");
        s.Settle();
        var onAList = s.TopLeft(s.Seen<Button>().Single(b => b.Classes.Contains("back")));
        s.Pages.Open("hub/kestrel");
        s.Settle();
        Assert.Equal(onAList, s.TopLeft(s.Seen<Button>().Single(b => b.Classes.Contains("back"))));
    });

    [Fact]
    public Task AHeading_IsBiggerThanItsRows_AndTitle_BiggerThanHeadings() => Shown(s =>
    {
        s.Open("hub");
        double SizeOf(string name) => s.Seen<TextBlock>().First(t => t.Classes.Contains(name)).FontSize;
        Assert.InRange(SizeOf("lg-type-heading") / SizeOf("lg-type-row"), 1.2, 1.5);
        Assert.InRange(SizeOf("lg-type-hub") / SizeOf("lg-type-heading"), 1.4, 2);
    });

    /// <summary>Pictures to look at: set LOCALGUARD_PICTURES to a folder.</summary>
    [Fact]
    public Task Pages_AreNotEmpty() => Shown(s =>
    {
        foreach (var path in Samples.Paths)
        {
            s.Open(path);
            if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is { Length: > 0 }) s.Settle(TimeSpan.FromSeconds(1.2)); // until nothing moves
            using var picture = s.Window.CaptureRenderedFrame();
            Assert.NotNull(picture);
            if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is { Length: > 0 } folder) picture.Save(Path.Combine(folder, path.Replace('/', '-') + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
            Assert.NotEmpty(s.Seen<TextBlock>());
        }
    });

    private static object? Brush(string name) => Application.Current!.TryGetResource(name, Avalonia.Styling.ThemeVariant.Dark, out var brush) ? brush : null;

    private static object? Picture(object value) => PictureConverter.Instance.Convert(value, typeof(IImage), null, System.Globalization.CultureInfo.InvariantCulture);

    private static async Task Shown(Action<Stage> test)
    {
        await AppThread.Session.Dispatch(() =>
        {
            var stage = new Stage();
            try
            {
                test(stage);
            }
            finally
            {
                stage.Window.Close();
            }
        }, TestContext.Current.CancellationToken);
    }

    private sealed class Stage
    {
        public Stage()
        {
            Source = new Samples();
            Pages = new PageNavigator([Source]);
            Window = new Window { Width = 1048, Height = 800, Content = new PageView { DataContext = Pages } };
            Window.Show();
        }

        public Samples Source { get; }
        public PageNavigator Pages { get; }
        public Window Window { get; }

        public void Open(string path)
        {
            Pages.OpenRoot(path);
            Settle();
        }

        public void Tick()
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }

        public void Settle()
        {
            for (var i = 0; i < 60; i++) Tick();
        }

        public void Settle(TimeSpan time)
        {
            for (var end = DateTime.UtcNow + time; DateTime.UtcNow < end; Thread.Sleep(20)) Settle();
        }

        /// <summary>Waits as long as something still changes, for 10 seconds at most.</summary>
        public void SettleWhile<T>(Func<T> changes)
        {
            var before = changes();
            for (var end = DateTime.UtcNow.AddSeconds(10); DateTime.UtcNow < end; before = changes())
            {
                Settle(TimeSpan.FromSeconds(0.15));
                if (EqualityComparer<T>.Default.Equals(before, changes())) return;
            }
        }

        public IEnumerable<T> Seen<T>() where T : Control => Window.GetVisualDescendants().OfType<T>().Where(c => c.IsEffectivelyVisible);

        public T Named<T>(string name) where T : Control => Seen<T>().Single(c => AutomationProperties.GetName(c) == name);

        public Point TopLeft(Control control) => control.TranslatePoint(default, Window)!.Value;

        public void Click(Control control)
        {
            var point = control.TranslatePoint(new Point(control.Bounds.Width / 2, control.Bounds.Height / 2), Window)!.Value;
            Window.MouseDown(point, MouseButton.Left);
            Window.MouseUp(point, MouseButton.Left);
            Settle();
        }
    }

    private sealed class Samples : IPageSource
    {
        private bool _kestrelIsDone;

        public event EventHandler? Changed;

        public static IReadOnlyList<string> Paths { get; } = ["home", "calm", "hub", "hub/kestrel", "options"];

        public string Did { get; private set; } = string.Empty;

        public bool KestrelIsDone
        {
            get => _kestrelIsDone;
            set { _kestrelIsDone = value; Changed?.Invoke(this, EventArgs.Empty); }
        }

        public Page? Build(string path) => path switch
        {
            "home" => new Page
            {
                Kind = PageKind.Home, Title = "3 things to fix", Lead = "Checked today at 9:41", Score = new Score(62, Tone.Bad), Buttons = [new PageButton("Fix All", () => { })],
                Groups =
                [
                    new Group("Fix now", [new Row("firewall", "Windows Firewall is off") { Icon = PageIcon.Danger, IsBig = true, Path = "hub/kestrel", Button = new RowButton("Turn On", () => { Did = "firewall"; return Task.CompletedTask; }) }]) { Sign = Tone.Bad },
                    new Group("Can wait",
                    [
                        new Row("updates", "13 app updates") { Icon = PageIcon.Update, Path = "hub", Button = new RowButton("Update", () => Task.CompletedTask) },
                        new Row("path", "2 broken folders in PATH") { Icon = PageIcon.Path, Path = "hub" }
                    ]) { Sign = Tone.Wait }
                ]
            },
            "calm" => new Page
            {
                Kind = PageKind.Home, Title = "Nothing to do", Lead = "Checked today at 9:41", Score = new Score(100, Tone.Good), Buttons = [new PageButton("Scan Again", () => { }, ButtonRole.Second)],
                Hint = new Row("hint", "2 small hints") { Path = "hub" }
            },
            "hub" => new Page
            {
                Kind = PageKind.Hub, Title = "Updates", Lead = "13 apps have a newer version", Buttons = [new PageButton("Look Again", () => { }, ButtonRole.Second), new PageButton("Update All", () => { })],
                Groups =
                [
                    new Group("Apps",
                    [
                        KestrelIsDone ? new Row("kestrel", "Kestrel") { Icon = PageIcon.Web, Value = "Done", Tone = Tone.Good } : new Row("kestrel", "Kestrel") { Icon = PageIcon.Web, Value = "131 to 132", Path = "hub/kestrel" },
                        new Row("papyrus", "Papyrus") { Icon = PageIcon.Pdf, Value = "3.1 to 3.2", Path = "hub/kestrel" },
                        new Row("tuba", "Tuba") { Icon = PageIcon.Sound, Busy = "Installing" },
                        new Row("long", "A very long name that nobody would ever give to an app but somebody did it anyway") { Icon = PageIcon.Archive, Value = "1.0 to 2.0", Path = "hub/kestrel" },
                        new Row("a", "Atlas") { Icon = PageIcon.Apps, Path = "hub/kestrel" }, new Row("b", "Drum") { Icon = PageIcon.Apps, Path = "hub/kestrel" }
                    ]) { Detail = "6" },
                    new Group(string.Empty, [new Row("rules", "Update rules") { Icon = PageIcon.Settings, Path = "options" }, new Row("web", "Release notes") { Icon = PageIcon.Web, Outside = () => Did = "web" }]) { Footer = "Updates come from the makers of the apps." }
                ]
            },
            "hub/kestrel" => new Page
            {
                Kind = PageKind.One, Icon = PageIcon.Web, Title = "Kestrel", Lead = "A newer version closes 2 vulnerabilities.", Buttons = [new PageButton("Not Now", () => { }, ButtonRole.Second), new PageButton("Update", () => { })],
                Groups = [new Group("About", [new Row("now", "Installed") { Value = "131" }, new Row("new", "Newest") { Value = "132" }, new Row("holes", "Known vulnerabilities") { Value = "2", Tone = Tone.Bad, Path = "hub" }])]
            },
            "options" => new Page
            {
                Kind = PageKind.Hub, Title = "Options", Lead = KestrelIsDone ? "Changed" : string.Empty,
                Groups =
                [
                    new Group("Automatic", [new SwitchRow("auto", "Update by itself", false, on => Did = $"auto {on}") { Icon = PageIcon.Update }, new SwitchRow("tell", "Tell me about vulnerabilities", true, _ => { }), new ChoiceRow("wait", "Wait before updating", ["No wait", "3 days"], "3 days", _ => { })]),
                    new Group("Clean", [new TickRow("cache", "Browser caches", true, on => Did = $"cache {on}") { Value = "2.1 GB" }, new TickRow("temp", "Old temporary files", false, _ => { }) { Value = "340 MB" }])
                ]
            },
            _ => null
        };
    }
}
