using Avalonia;
using Avalonia.Controls;

namespace LocalGuard.App.Views;

/// <summary>Keeps a window inside the part of the screen that is not covered by the taskbar.</summary>
internal static class WindowFit
{
    // Windows adds an invisible edge around each window
    private const double Edge = 16;

    public static Size Fit(Size wanted, PixelRect workArea, double scaling)
    {
        var room = workArea.Size.ToSize(scaling);
        return new Size(Math.Min(wanted.Width, room.Width - Edge), Math.Min(wanted.Height, room.Height - Edge));
    }

    /// <summary>Call before the window is shown. The smallest size shrinks too, otherwise it would push the window out again.</summary>
    public static void Apply(Window window)
    {
        if ((window.Screens.Primary ?? (window.Screens.All is [var first, ..] ? first : null)) is not { } screen) return;
        var size = Fit(new Size(window.Width, window.Height), screen.WorkingArea, screen.Scaling);
        window.MinWidth = Math.Min(window.MinWidth, size.Width);
        window.MinHeight = Math.Min(window.MinHeight, size.Height);
        window.Width = size.Width;
        window.Height = size.Height;
    }
}
