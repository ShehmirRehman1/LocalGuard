using System.ComponentModel;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LocalGuard.App.Pages;

namespace LocalGuard.App.Views;

/// <summary>Draws the open page. Keeps the scroll position with the page, and the keyboard on the same row when the page is described again.</summary>
public sealed partial class PageView : UserControl
{
    /// <summary>So far down that the big title is no longer seen.</summary>
    private const double TitleIsGone = 64;
    private const double AroundUnfolded = 84;

    private PageNavigator? _pages;
    private string _shownPath = string.Empty;
    private string? _focusedName;
    private bool _isKeyboardUsed;

    /// <summary>The row that was opened last, until the person does something else. It can still grow, when the notes of a maker arrive.</summary>
    private string? _justUnfolded;

    public PageView()
    {
        InitializeComponent();
        Scroller.ScrollChanged += (_, _) =>
        {
            if (_pages is not null) _pages.Offset = Scroller.Offset.Y;
            Bar.Classes.Set("scrolled", Scroller.Offset.Y > TitleIsGone);
            KeepScoreInSight();
        };
        Scroller.SizeChanged += (_, e) => TellRoom(e.NewSize.Height);
        Scroller.LayoutUpdated += (_, _) => KeepScoreInSight();
        foreach (var moved in new RoutedEvent[] { PointerPressedEvent, PointerWheelChangedEvent, KeyDownEvent }) AddHandler(moved, (EventHandler<RoutedEventArgs>)((_, _) => _justUnfolded = null), RoutingStrategies.Tunnel);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_pages is not null)
        {
            _pages.PropertyChanging -= OnPageChanging;
            _pages.PropertyChanged -= OnPagesChanged;
            _pages.Unfolded = null;
        }

        _pages = DataContext as PageNavigator;
        if (_pages is null) return;
        TellRoom(Scroller.Bounds.Height);
        _pages.PropertyChanging += OnPageChanging;
        _pages.PropertyChanged += OnPagesChanged;
        _pages.Unfolded = OnUnfolded;
    }

    private void OnUnfolded(string key)
    {
        _justUnfolded = key;
        Dispatcher.UIThread.Post(ShowUnfolded, DispatcherPriority.Loaded);
    }

    /// <summary>Scrolls only as far as needed, and never so far that the row itself is gone.</summary>
    private void ShowUnfolded()
    {
        if (_justUnfolded is not { } key || Body.GetVisualDescendants().OfType<ContentControl>().FirstOrDefault(c => c.Classes.Contains("lg-inside") && (c.DataContext as Row)?.Key == key) is not { Parent: Control whole }) return;
        UpdateLayout();
        if (whole.TranslatePoint(default, Scroller) is not { } top) return;
        var hidden = top.Y + whole.Bounds.Height + AroundUnfolded - Scroller.Viewport.Height;
        var down = Math.Min(hidden, top.Y - AroundUnfolded);
        if (down > 0) Scroller.Offset = new Vector(0, Scroller.Offset.Y + down);
    }

    /// <summary>The score of Home stays in the middle of the window, however long the list beside it gets.</summary>
    private void KeepScoreInSight()
    {
        if (_pages?.Current is not { IsSplit: true } || Body.GetVisualDescendants().OfType<ContentControl>().FirstOrDefault(c => c.Classes.Contains("lg-score")) is not { Parent: Grid list } score) return;
        var top = list.TranslatePoint(default, Body)?.Y ?? 0;
        var wanted = Scroller.Offset.Y + ((Scroller.Viewport.Height - score.Bounds.Height) / 2) - top;
        var y = Math.Round(Math.Clamp(wanted, 0, Math.Max(0, list.Bounds.Height - score.Bounds.Height)));
        if (score.RenderTransform is not TranslateTransform now || Math.Abs(now.Y - y) > 0.5) score.RenderTransform = new TranslateTransform(0, y);
    }

    private void TellRoom(double height)
    {
        if (_pages is not null) _pages.Room = height;
    }

    /// <summary>The focus goes away together with the old rows, so it is noted before.</summary>
    private void OnPageChanging(object? sender, PropertyChangingEventArgs e)
    {
        if (e.PropertyName != nameof(PageNavigator.Current)) return;
        var focused = TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() as Control;
        _focusedName = focused is not null && this.IsVisualAncestorOf(focused) ? AutomationProperties.GetName(focused) : null;
        _isKeyboardUsed = focused?.Classes.Contains(":focus-visible") == true;
    }

    private void OnPagesChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(PageNavigator.BackText) || _pages is not { } pages) return;
        var isNewPage = pages.Path != _shownPath;
        var offset = pages.Offset;
        var name = isNewPage ? null : _focusedName;
        _shownPath = pages.Path;
        if (isNewPage)
        {
            Body.Classes.Remove("lg-enter");
            Body.Classes.Add("lg-enter");
        }

        // The rows exist only after the next layout
        Dispatcher.UIThread.Post(() =>
        {
            Scroller.Offset = new Vector(0, offset);
            if (isNewPage) _justUnfolded = null;
            else ShowUnfolded();
            if (name is not null) this.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Focusable && AutomationProperties.GetName(c) == name)?.Focus(_isKeyboardUsed ? NavigationMethod.Tab : NavigationMethod.Pointer); // only the keyboard needs the marker
        }, DispatcherPriority.Loaded);
    }
}
