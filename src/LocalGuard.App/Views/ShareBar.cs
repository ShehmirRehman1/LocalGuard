using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using LocalGuard.App.Pages;

namespace LocalGuard.App.Views;

/// <summary>A round bar whose parts are as long as their share. Small parts stay visible.</summary>
public sealed class ShareBar : Control
{
    private const double Gap = 3;
    private const double Shortest = 6;

    public static readonly StyledProperty<IReadOnlyList<BarPart>?> PartsProperty = AvaloniaProperty.Register<ShareBar, IReadOnlyList<BarPart>?>(nameof(Parts));

    static ShareBar() => AffectsRender<ShareBar>(PartsProperty);

    public IReadOnlyList<BarPart>? Parts { get => GetValue(PartsProperty); set => SetValue(PartsProperty, value); }

    public override void Render(DrawingContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var parts = Parts?.Where(p => p.Size > 0).ToList() ?? [];
        var whole = parts.Sum(p => p.Size);
        if (whole <= 0) return;
        var room = Bounds.Width - Gap * (parts.Count - 1) - Shortest * parts.Count;
        if (room <= 0) return;
        using var clip = context.PushClip(new RoundedRect(new Rect(Bounds.Size), Bounds.Height / 2));
        var x = 0.0;
        foreach (var part in parts)
        {
            var width = Shortest + room * part.Size / whole;
            context.FillRectangle(BrushOf(part), new Rect(x, 0, width, Bounds.Height), 3);
            x += width + Gap;
        }
    }

    public static string TokenOf(BarPart part) => part.IsRest ? "LgBgHover" : part.Tone switch { Tone.Wait => "LgWarning", Tone.Bad => "LgDanger", Tone.Good => "LgSuccess", _ => "LgAccent" };

    private IBrush BrushOf(BarPart part) => this.TryFindResource(TokenOf(part), ActualThemeVariant, out var found) && found is IBrush brush ? brush : Brushes.Transparent;
}
