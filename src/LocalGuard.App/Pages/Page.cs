using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LocalGuard.App.Pages;

public enum PageKind
{
    /// <summary>A list of things, in one column.</summary>
    Hub,

    /// <summary>One thing with a big picture, in the middle of the window.</summary>
    One,

    /// <summary>The score on the left and the problems on the right. Without problems the score moves to the middle.</summary>
    Home
}

public enum Tone
{
    Quiet,
    Good,

    /// <summary>A clock beside a heading: there is time for it.</summary>
    Later,

    /// <summary>A triangle beside a heading: worth a look.</summary>
    Wait,
    Bad
}

public enum ButtonRole
{
    /// <summary>White. At most one on a page.</summary>
    Main,
    Second,

    /// <summary>Red, for deleting.</summary>
    Danger
}

/// <summary>A button below or beside the title.</summary>
public sealed class PageButton(string text, Func<Task> run, ButtonRole role = ButtonRole.Main)
{
    public PageButton(string text, Action run, ButtonRole role = ButtonRole.Main) : this(text, () => { run(); return Task.CompletedTask; }, role)
    {
    }

    public string Text { get; } = text;
    public ButtonRole Role { get; } = role;
    public bool IsSecond => Role == ButtonRole.Second;
    public bool IsDanger => Role == ButtonRole.Danger;
    public IAsyncRelayCommand Command { get; } = new AsyncRelayCommand(run);
}

/// <param name="Points">0 to 100, or null before the first scan.</param>
public sealed record Score(int? Points, Tone Tone)
{
    public string Text => Points?.ToString() ?? "–";
    public double Angle => (Points ?? 0) * 3.6;
}

/// <summary>Rows that belong together, on one surface with their heading.</summary>
public sealed partial class Group : ObservableObject
{
    private readonly IReadOnlyList<Row> _rows;
    [ObservableProperty] private bool _isOpen;

    public Group(string heading, IEnumerable<Row> rows)
    {
        Heading = heading;
        _rows = [.. rows];
        if (_rows.Count == 0) throw new ArgumentException($"{heading} has no rows.", nameof(rows));
        if (_rows.Select(r => r.Id).Distinct(StringComparer.Ordinal).Count() != _rows.Count) throw new ArgumentException($"Two rows of {heading} have the same id.", nameof(rows));
    }

    public string Heading { get; }
    public int Count => _rows.Count;
    public bool HasHeading => Heading.Length > 0;

    /// <summary>The small sign before the heading. Quiet shows none.</summary>
    public Tone Sign { get; init; }

    /// <summary>At the end of the heading, such as how many there are.</summary>
    public string Detail { get; init; } = string.Empty;

    /// <summary>One small line below the group.</summary>
    public string Footer { get; init; } = string.Empty;
    public bool HasFooter => Footer.Length > 0;

    /// <summary>More rows than this wait behind "Show more". 0 shows all.</summary>
    public int Most { get; init; }

    // One hidden row is no reason for a click
    public bool HasMore => !IsOpen && Most > 0 && _rows.Count > Most + 1;
    public string MoreText => $"Show {_rows.Count - Most} More";
    public IEnumerable<Row> Visible => HasMore ? _rows.Take(Most) : _rows;

    public bool LooksLike(Group other) =>
        (Heading, Sign, Detail, Footer) == (other.Heading, other.Sign, other.Detail, other.Footer) &&
        _rows.Count == other._rows.Count && _rows.Zip(other._rows).All(r => r.First.LooksLike(r.Second));

    [RelayCommand]
    private void ShowMore() => IsOpen = true;

    partial void OnIsOpenChanged(bool value)
    {
        OnPropertyChanged(nameof(HasMore));
        OnPropertyChanged(nameof(Visible));
    }
}

/// <summary>A place to type above a page. The page keeps one and the same, so typing goes on while the rows change.</summary>
public sealed partial class SearchField(string hint, Action change) : ObservableObject
{
    [ObservableProperty] private string _text = string.Empty;

    public string Hint { get; } = hint;
    public bool IsEmpty => string.IsNullOrWhiteSpace(Text);

    /// <summary>True when one of the texts contains every typed word.</summary>
    public bool Finds(params string?[] texts) => (Text ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).All(word => texts.Any(t => t?.Contains(word, StringComparison.OrdinalIgnoreCase) == true));

    partial void OnTextChanged(string value) => change();
}

/// <summary>Everything a screen shows. One view draws all pages, so no page can look different from the others.</summary>
public sealed class Page
{
    private readonly IReadOnlyList<PageButton> _buttons = [];

    public required PageKind Kind { get; init; }
    public required string Title { get; init; }

    /// <summary>One line below the title.</summary>
    public string Lead { get; init; } = string.Empty;
    public PageIcon? Icon { get; init; }

    /// <summary>The picture of an installed app. Goes before <see cref="Icon"/>.</summary>
    public IImage? Picture { get; init; }
    public Score? Score { get; init; }
    public SearchField? Search { get; init; }

    public IReadOnlyList<PageButton> Buttons
    {
        get => _buttons;
        init => _buttons = value.Count(b => b.Role != ButtonRole.Second) <= 1 ? value : throw new ArgumentException("A page has one main button.", nameof(value));
    }

    /// <summary>A quiet line that opens something, below the buttons of Home.</summary>
    public Row? Hint { get; init; }
    public IReadOnlyList<Group> Groups { get; init; } = [];

    public bool IsHub => Kind == PageKind.Hub;

    /// <summary>With a search field, the title stays above it instead.</summary>
    public bool ScrollsHeader => IsHub && Search is null;
    public bool IsOne => Kind == PageKind.One;
    public bool IsHome => Kind == PageKind.Home;
    /// <summary>Home with its list beside the score.</summary>
    public bool IsSplit => IsHome && !IsCalm;
    public bool HasLead => Lead.Length > 0;
    public bool HasButtons => Buttons.Count > 0;

    /// <summary>Home without problems.</summary>
    public bool IsCalm => IsHome && Groups.All(g => g.Sign is Tone.Quiet or Tone.Good);

    /// <summary>True when a person would see no difference. What a click does is not compared, so actions look up what they need when they run.</summary>
    public bool LooksLike(Page other) =>
        (Kind, Title, Lead, Icon, Score) == (other.Kind, other.Title, other.Lead, other.Icon, other.Score) &&
        ReferenceEquals(Picture, other.Picture) && ReferenceEquals(Search, other.Search) &&
        Buttons.Select(b => (b.Text, b.Role)).SequenceEqual(other.Buttons.Select(b => (b.Text, b.Role))) &&
        (Hint is null ? other.Hint is null : other.Hint is not null && Hint.LooksLike(other.Hint)) &&
        Groups.Count == other.Groups.Count && Groups.Zip(other.Groups).All(g => g.First.LooksLike(g.Second));
}
