using Avalonia;
using Avalonia.Controls;

namespace LocalGuard.App.Views;

/// <summary>Puts short things side by side, in as many columns as fit. In a narrow window it is one column.</summary>
public sealed class ColumnsPanel : Panel
{
    public static readonly StyledProperty<double> NarrowestProperty = AvaloniaProperty.Register<ColumnsPanel, double>(nameof(Narrowest), 200);
    public static readonly StyledProperty<int> MostProperty = AvaloniaProperty.Register<ColumnsPanel, int>(nameof(Most), 4);
    public static readonly StyledProperty<double> GapProperty = AvaloniaProperty.Register<ColumnsPanel, double>(nameof(Gap), 24);
    public static readonly StyledProperty<double> LineGapProperty = AvaloniaProperty.Register<ColumnsPanel, double>(nameof(LineGap), 16);
    public static readonly StyledProperty<bool> IsDownFirstProperty = AvaloniaProperty.Register<ColumnsPanel, bool>(nameof(IsDownFirst));

    static ColumnsPanel() => AffectsMeasure<ColumnsPanel>(NarrowestProperty, MostProperty, GapProperty, LineGapProperty, IsDownFirstProperty);

    public double Narrowest { get => GetValue(NarrowestProperty); set => SetValue(NarrowestProperty, value); }

    /// <summary>More columns than this are never made.</summary>
    public int Most { get => GetValue(MostProperty); set => SetValue(MostProperty, value); }
    public double Gap { get => GetValue(GapProperty); set => SetValue(GapProperty, value); }
    public double LineGap { get => GetValue(LineGapProperty); set => SetValue(LineGapProperty, value); }

    /// <summary>For text: the first column is read to its end before the second one, and both are about as long.</summary>
    public bool IsDownFirst { get => GetValue(IsDownFirstProperty); set => SetValue(IsDownFirstProperty, value); }

    protected override Size MeasureOverride(Size availableSize)
    {
        var width = double.IsInfinity(availableSize.Width) ? (Narrowest * Most) + (Gap * (Most - 1)) : availableSize.Width;
        var column = ColumnWidth(width, ColumnsIn(width));
        foreach (var child in Children) child.Measure(new Size(column, double.PositiveInfinity));
        return new Size(width, Place(width, null));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Place(finalSize.Width, (child, place) => child.Arrange(place));
        return finalSize;
    }

    internal int ColumnsIn(double width) => Math.Clamp((int)((width + Gap) / (Narrowest + Gap)), 1, Math.Max(1, Most));

    private double ColumnWidth(double width, int columns) => Math.Max(0, (width - (Gap * (columns - 1))) / columns);

    /// <returns>How high everything is together.</returns>
    private double Place(double width, Action<Control, Rect>? put)
    {
        var columns = ColumnsIn(width);
        var column = ColumnWidth(width, columns);
        return IsDownFirst ? PlaceDown(columns, column, put) : PlaceAcross(columns, column, put);
    }

    private double PlaceAcross(int columns, double width, Action<Control, Rect>? put)
    {
        var y = 0.0;
        for (var i = 0; i < Children.Count; i += columns)
        {
            var line = Children.Skip(i).Take(columns).ToList();
            var height = line.Max(c => c.DesiredSize.Height);
            for (var n = 0; n < line.Count; n++) put?.Invoke(line[n], new Rect(n * (width + Gap), y, width, height));
            y += height + LineGap;
        }

        return Math.Max(0, y - LineGap);
    }

    private double PlaceDown(int columns, double width, Action<Control, Rect>? put)
    {
        var share = Children.Sum(c => c.DesiredSize.Height + LineGap) / columns;
        var (x, y, highest) = (0, 0.0, 0.0);
        foreach (var child in Children)
        {
            // The middle of a thing decides on which side of the cut it stands
            if (x < columns - 1 && y > 0 && y + (child.DesiredSize.Height / 2) > share) (x, y) = (x + 1, 0);
            put?.Invoke(child, new Rect(x * (width + Gap), y, width, child.DesiredSize.Height));
            y += child.DesiredSize.Height + LineGap;
            highest = Math.Max(highest, y - LineGap);
        }

        return highest;
    }
}
