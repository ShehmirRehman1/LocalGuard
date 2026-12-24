using System.Globalization;
using Avalonia;
using Avalonia.Data.Converters;
using Avalonia.Media;
using LocalGuard.App.Pages;

namespace LocalGuard.App.Converters;

/// <summary>The picture of a row, of a page or of the sign before a heading.</summary>
public sealed class PictureConverter : IValueConverter
{
    public static readonly PictureConverter Instance = new();

    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        Row { Picture: { } picture } => picture,
        Page { Picture: { } picture } => picture,
        Page { Icon: { } icon } => Find($"LgIcon{icon}"),
        Row { Icon: { } icon } => Find($"LgIcon{icon}"),
        SearchResult { Picture: { } picture } => picture,
        SearchResult { Icon: var icon } => Find($"LgIcon{icon}"),
        PageIcon icon => Find($"LgIcon{icon}"),
        Tone and not Tone.Quiet => Find($"LgSign{value}"),
        _ => null
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();

    private static IImage? Find(string key) => Application.Current?.TryGetResource(key, null, out var found) == true ? found as IImage : null;
}
