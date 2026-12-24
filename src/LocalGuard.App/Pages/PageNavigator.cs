using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Guide;

namespace LocalGuard.App.Pages;

/// <summary>Describes the pages of one part of the app.</summary>
public interface IPageSource
{
    /// <summary>Something a page shows has changed.</summary>
    event EventHandler? Changed;

    /// <summary>Null when the page belongs to another part.</summary>
    /// <param name="path">Such as "updates" or "updates/rules".</param>
    Page? Build(string path);

    /// <summary>What the last scan found here and what has a page of its own, for the search.</summary>
    IEnumerable<Thing> Things => [];
}

/// <summary>Something of this PC that a person can look for by its name.</summary>
/// <param name="Where">What it is, such as "App".</param>
/// <param name="Picture">Its own picture. Read only when it is shown.</param>
public sealed record Thing(string Name, string Where, string Path, PageIcon Icon, Func<Avalonia.Media.IImage>? Picture = null);

/// <summary>Which page is open, and the way back.</summary>
public sealed partial class PageNavigator : ObservableObject
{
    private readonly IReadOnlyList<IPageSource> _sources;
    private readonly List<Stop> _stops = [];

    [ObservableProperty] private Page? _current;

    /// <summary>How far down the page is scrolled. The view keeps it up to date, so Back returns to the same place.</summary>
    [ObservableProperty] private double _offset;

    public PageNavigator(IReadOnlyList<IPageSource> sources)
    {
        _sources = sources;
        foreach (var source in sources) source.Changed += (_, _) => Refresh();
    }

    public IEnumerable<Thing> Things => _sources.SelectMany(s => s.Things);

    public string Path => _stops.Count == 0 ? string.Empty : _stops[^1].Path;

    /// <summary>The part of the app, which the side menu marks.</summary>
    public string Root => _stops.Count == 0 ? string.Empty : _stops[0].Path;
    public bool CanGoBack => _stops.Count > 1;

    /// <summary>The name of the page that Back opens.</summary>
    public string BackText => CanGoBack ? _stops[^2].Title : string.Empty;

    /// <summary>From the side menu: starts a new way.</summary>
    public void OpenRoot(string path)
    {
        var page = Build(path);
        _stops.Clear();
        _stops.Add(new Stop(path, NameOf(path, page)));
        Show(page, _stops[^1]);
    }

    public void Open(string path)
    {
        var page = Build(path);
        Remember();
        _stops.Add(new Stop(path, NameOf(path, page)));
        Show(page, _stops[^1]);
    }

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        _stops.RemoveAt(_stops.Count - 1);
        Show(Build(Path), _stops[^1]);
    }

    [RelayCommand]
    private void OpenRow(Row row)
    {
        if (row.Path is { } path) Open(path);
        else row.Outside?.Invoke();
    }

    /// <summary>Describes the open page again and stays at the same place. A page that would look the same is left alone,
    /// so a switch can finish its movement and the keyboard stays where it is.</summary>
    public void Refresh()
    {
        if (_stops.Count == 0) return;
        var page = Build(Path);
        if (Current is { } shown && page.LooksLike(shown)) return;
        Remember();
        _stops[^1] = _stops[^1] with { Title = NameOf(Path, page) };
        Show(page, _stops[^1]);
    }

    /// <summary>Keeps the scroll position and the opened groups of the page that is about to be left.</summary>
    private void Remember()
    {
        if (_stops.Count == 0 || Current is null) return;
        _stops[^1] = _stops[^1] with { Offset = Offset, Opened = [.. Current.Groups.Where(g => g.IsOpen).Select(g => g.Heading)] };
    }

    private void Show(Page page, Stop stop)
    {
        foreach (var group in page.Groups) group.IsOpen = stop.Opened.Contains(group.Heading, StringComparer.Ordinal);
        Current = page;
        Offset = stop.Offset;
        OnPropertyChanged(nameof(Path));
        OnPropertyChanged(nameof(Root));
        OnPropertyChanged(nameof(CanGoBack));
        OnPropertyChanged(nameof(BackText));
        BackCommand.NotifyCanExecuteChanged();
    }

    // The first page of a part has its state as the title, such as "7 updates"
    private static string NameOf(string path, Page page) => AppGuide.Screens.FirstOrDefault(s => s.Key == path)?.Name ?? page.Title;

    private Page Build(string path) => _sources.Select(s => s.Build(path)).FirstOrDefault(p => p is not null) ?? throw new ArgumentException($"No page is called {path}.", nameof(path));

    private sealed record Stop(string Path, string Title)
    {
        public double Offset { get; init; }
        public IReadOnlyList<string> Opened { get; init; } = [];
    }
}
