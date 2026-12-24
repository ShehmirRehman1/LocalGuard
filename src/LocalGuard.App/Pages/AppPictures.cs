using System.Globalization;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using LocalGuard.Core.Logging;
using LocalGuard.Platform.Windows;

namespace LocalGuard.App.Pages;

/// <summary>The pictures of the installed apps. A page is there at once with letters, and the pictures follow as they are read.</summary>
public sealed class AppPictures(Func<string, string?, AppIcon?> find)
{
    private readonly Dictionary<string, IImage> _pictures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<(string Name, string? Id)> _waiting = [];
    private bool _isReading;

    /// <summary>Some more pictures are there.</summary>
    public event EventHandler? Changed;

    /// <param name="id">What the app is called at its source.</param>
    public IImage For(string name, string? id)
    {
        if (_pictures.TryGetValue(name, out var known)) return known;
        var letter = new LetterPicture(name);
        _pictures[name] = letter;
        _waiting.Enqueue((name, id));
        if (!_isReading) _ = ReadAsync();
        return letter;
    }

    private async Task ReadAsync()
    {
        _isReading = true;
        try
        {
            while (_waiting.Count > 0)
            {
                // A handful at a time, so a long list does not redraw for every single picture
                List<(string Name, string? Id)> some = [];
                while (some.Count < 24 && _waiting.TryDequeue(out var next)) some.Add(next);
                var found = await Task.Run(() => some.Select(a => (a.Name, Picture: Read(a.Name, a.Id))).Where(p => p.Picture is not null).ToList());
                if (found.Count == 0) continue;
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    foreach (var (name, picture) in found) _pictures[name] = picture!;
                    Changed?.Invoke(this, EventArgs.Empty);
                });
            }
        }
        finally
        {
            _isReading = false;
        }
    }

    private static WriteableBitmap FromPoints(IconPixels points)
    {
        var picture = new WriteableBitmap(new PixelSize(points.Width, points.Height), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Unpremul);
        using var memory = picture.Lock();
        for (var line = 0; line < points.Height; line++) Marshal.Copy(points.Bgra, line * points.Width * 4, memory.Address + (line * memory.RowBytes), points.Width * 4);
        return picture;
    }

    private Bitmap? Read(string name, string? id)
    {
        try
        {
            return find(name, id) switch
            {
                { Pixels: { } p } => FromPoints(p),
                { File: { } file } => new Bitmap(file),
                _ => null
            };
        }
        catch (Exception ex)
        {
            // A damaged picture must not stop the others
            RunContext.Log.Info("AppIcons", $"The picture of {name} could not be read: {ex.Message}");
            return null;
        }
    }
}

/// <summary>A tile with the first letter, for an app without a picture.</summary>
public sealed class LetterPicture(string name) : IImage
{
    private const double Side = 36;

    public string Letter { get; } = name.FirstOrDefault(char.IsLetterOrDigit) is var c && c != default ? char.ToUpperInvariant(c).ToString() : "?";
    public Size Size => new(Side, Side);

    public void Draw(DrawingContext context, Rect sourceRect, Rect destRect)
    {
        var scale = destRect.Width / Side;
        context.DrawRectangle(Find("LgLetterTile"), null, destRect, 9 * scale, 9 * scale);
        var text = new FormattedText(Letter, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface("Inter", weight: FontWeight.SemiBold), 17 * scale, Find("LgTextPrimary"));
        context.DrawText(text, new Point(destRect.X + ((destRect.Width - text.Width) / 2), destRect.Y + ((destRect.Height - text.Height) / 2)));
    }

    private static IBrush? Find(string key) => Application.Current?.TryGetResource(key, null, out var found) == true ? found as IBrush : null;
}
