using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using LocalGuard.App.Pages;

namespace LocalGuard.App.Views;

/// <summary>Four short bars, of which as many are filled as something is high.</summary>
public sealed class LevelMeter : Control
{
    private const int Steps = 4;
    private const double Gap = 4;

    public static readonly StyledProperty<int> LevelProperty = AvaloniaProperty.Register<LevelMeter, int>(nameof(Level));
    public static readonly StyledProperty<Tone> ToneProperty = AvaloniaProperty.Register<LevelMeter, Tone>(nameof(Tone));

    static LevelMeter() => AffectsRender<LevelMeter>(LevelProperty, ToneProperty);

    public int Level { get => GetValue(LevelProperty); set => SetValue(LevelProperty, value); }
    public Tone Tone { get => GetValue(ToneProperty); set => SetValue(ToneProperty, value); }

    public override void Render(DrawingContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var width = (Bounds.Width - (Gap * (Steps - 1))) / Steps;
        if (width <= 0) return;
        for (var i = 0; i < Steps; i++) context.FillRectangle(BrushOf(i < Level ? TokenOf(Tone) : "LgFillHover"), new Rect(i * (width + Gap), 0, width, Bounds.Height), (float)(Bounds.Height / 2));
    }

    public static string TokenOf(Tone tone) => tone switch { Tone.Bad => "LgDanger", Tone.Wait => "LgWarning", _ => "LgTextSecondary" };

    private IBrush BrushOf(string token) => this.TryFindResource(token, ActualThemeVariant, out var found) && found is IBrush brush ? brush : Brushes.Transparent;
}
