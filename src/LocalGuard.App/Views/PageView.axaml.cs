using System.ComponentModel;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LocalGuard.App.Pages;

namespace LocalGuard.App.Views;

/// <summary>Draws the open page. Keeps the scroll position with the page, and the keyboard on the same row when the page is described again.</summary>
public sealed partial class PageView : UserControl
{
    /// <summary>So far down that the big title is no longer seen.</summary>
    private const double TitleIsGone = 64;

    private PageNavigator? _pages;
    private string _shownPath = string.Empty;
    private string? _focusedName;
    private bool _isKeyboardUsed;

    public PageView()
    {
        InitializeComponent();
        Scroller.ScrollChanged += (_, _) =>
        {
            if (_pages is not null) _pages.Offset = Scroller.Offset.Y;
            Bar.Classes.Set("scrolled", Scroller.Offset.Y > TitleIsGone);
        };
        Scroller.SizeChanged += (_, e) => TellRoom(e.NewSize.Height);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_pages is not null)
        {
            _pages.PropertyChanging -= OnPageChanging;
            _pages.PropertyChanged -= OnPagesChanged;
        }

        _pages = DataContext as PageNavigator;
        if (_pages is null) return;
        TellRoom(Scroller.Bounds.Height);
        _pages.PropertyChanging += OnPageChanging;
        _pages.PropertyChanged += OnPagesChanged;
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
            if (name is not null) this.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Focusable && AutomationProperties.GetName(c) == name)?.Focus(_isKeyboardUsed ? NavigationMethod.Tab : NavigationMethod.Pointer); // only the keyboard needs the marker
        }, DispatcherPriority.Loaded);
    }
}
