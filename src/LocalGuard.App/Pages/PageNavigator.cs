using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.Pages;

/// <summary>Describes the pages of one part of the app.</summary>
public interface IPageSource
{
    /// <summary>Something a page shows has changed.</summary>
    event EventHandler? Changed;

    /// <summary>Null when the page belongs to another part.</summary>
    /// <param name="path">Such as "updates" or "updates/rules".</param>
    Page? Build(string path);

    /// <summary>What this part shows about a problem: the rows with their buttons, and what solves it. A problem then needs no
    /// button that only leads to another page. Null when the problem belongs to another part.</summary>
    /// <param name="problem">The id of a <see cref="LocalGuard.Core.Reports.TodoItem"/> or of a finding.</param>
    /// <param name="updates">The waiting updates that solve it.</param>
    Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates) => null;

    /// <summary>A person opened this page, or unfolded it. Building a page never asks the internet, because a page is also built to draw its row.</summary>
    void Opened(string path)
    {
    }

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
    private string _shownPath = string.Empty;
    private readonly List<Stop> _stops = [];

    /// <summary>What the rows lead to. Kept as long as a page is open, because a page asks for each of its rows.</summary>
    private readonly Dictionary<string, Opening> _openings = new(StringComparer.Ordinal);

    [ObservableProperty] private Page? _current;

    /// <summary>How far down the page is scrolled. The view keeps it up to date, so Back returns to the same place.</summary>
    [ObservableProperty] private double _offset;

    /// <summary>How high the part of the window is that shows the page. The view keeps it up to date.</summary>
    [ObservableProperty] private double _room;

    public PageNavigator(IReadOnlyList<IPageSource> sources)
    {
        _sources = sources;
        foreach (var source in sources) source.Changed += (_, _) => Refresh();
    }

    public IEnumerable<Thing> Things => _sources.SelectMany(s => s.Things);

    public Page? About(string problem, IReadOnlyList<PendingUpdateItem> updates) => _sources.Select(s => s.About(problem, updates)).FirstOrDefault(p => p is { Groups.Count: > 0 } or { HasButtons: true });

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
        TellOpened(path);
    }

    private void TellOpened(string path)
    {
        foreach (var source in _sources) source.Opened(path);
    }

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        _stops.RemoveAt(_stops.Count - 1);
        Show(Build(Path), _stops[^1]);
    }

    /// <summary>One thing unfolds below its row, so nobody has to walk back and forth. A list opens as a page.</summary>
    /// <summary>A person opened this row, so what is in it has to be in sight.</summary>
    internal Action<string>? Unfolded { get; set; }

    [RelayCommand]
    private void OpenRow(Row row)
    {
        if (row.IsOpen)
        {
            row.Inside = null;
            _stops[^1].Unfolded.Remove(row.Key);
        }
        else if (row.Path is not { } path) row.Outside?.Invoke();
        else if (row.Key.Length > 0 && Build(path) is { Opening: Opening.Here } inside)
        {
            _stops[^1].Unfolded.Add(row.Key);
            TellOpened(path);
            Prepare(inside, row.Key, _stops[^1]);
            row.Inside = inside;
            Unfolded?.Invoke(row.Key);
        }
        else if (row.CanOpen) Open(path);
    }

    /// <summary>Tells every row how it opens, and unfolds again what was open.</summary>
    private void Prepare(Page page, string place, Stop stop)
    {
        foreach (var group in page.Groups)
        {
            foreach (var row in group.All)
            {
                row.Key = $"{place}/{group.Heading}/{row.Id}";
                row.Asks = OpeningOf;
                if (row.Path is not null && row.Button is null && group.Sign is not (Tone.Quiet or Tone.Good) && Build(row.Path) is { Opening: Opening.Here } solves) row.Offers = solves.Buttons;
                if (row.Path is null || !stop.Unfolded.Contains(row.Key) || Build(row.Path) is not { Opening: Opening.Here } inside) continue;
                Prepare(inside, row.Key, stop);
                row.Inside = inside;
            }
        }
    }

    private Opening OpeningOf(string path)
    {
        if (!_openings.TryGetValue(path, out var opening)) _openings[path] = opening = Build(path).Opening;
        return opening;
    }

    /// <summary>Describes the open page again and stays at the same place. A page that would look the same is left alone,
    /// so a switch can finish its movement and the keyboard stays where it is.</summary>
    public void Refresh()
    {
        if (_stops.Count == 0) return;
        var page = Build(Path);
        Prepare(page, Path, _stops[^1]);
        if (Current is { } shown && page.LooksLike(shown)) return;
        Remember();
        _stops[^1] = _stops[^1] with { Title = NameOf(Path, page) };
        Show(page, _stops[^1]);
    }

    /// <summary>Keeps the scroll position and the opened groups of the page that is about to be left.</summary>
    private void Remember()
    {
        if (_stops.Count == 0 || Current is null) return;
        _stops[^1] = _stops[^1] with { Offset = Offset, Asked = Current.Groups.Where(g => g.Asked > 0).DistinctBy(g => g.Heading, StringComparer.Ordinal).ToDictionary(g => g.Heading, g => g.Asked, StringComparer.Ordinal) };
    }

    partial void OnRoomChanged(double value) => Current?.Fit(value);

    private void Show(Page page, Stop stop)
    {
        if (stop.Path != _shownPath) _openings.Clear();
        _shownPath = stop.Path;
        Prepare(page, stop.Path, stop);
        foreach (var group in page.Groups) group.Ask(stop.Asked.GetValueOrDefault(group.Heading));
        page.Fit(Room);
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

        /// <summary>The rows whose thing is shown below them.</summary>
        public HashSet<string> Unfolded { get; } = new(StringComparer.Ordinal);

        /// <summary>The rows a person asked for, by the heading of their group.</summary>
        public IReadOnlyDictionary<string, int> Asked { get; init; } = new Dictionary<string, int>(StringComparer.Ordinal);
    }
}
