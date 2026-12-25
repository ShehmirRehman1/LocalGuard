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
    Bad,

    /// <summary>A question mark beside a heading: nobody could find out.</summary>
    Unknown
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
    public IAsyncRelayCommand Command => field ??= new AsyncRelayCommand(run, () => IsReady);

    /// <summary>False while something else runs. The button stays where it is, so that nothing jumps.</summary>
    public bool IsReady { get; init; } = true;

    public PageButton Waiting() => new(Text, run, Role) { IsReady = false };
}

/// <param name="Points">0 to 100, or null before the first scan.</param>
/// <param name="IsProgress">While a scan runs, the ring shows how far it is.</param>
public sealed record Score(int? Points, Tone Tone, bool IsProgress = false)
{
    public string Text => Points is not { } points ? "–" : IsProgress ? $"{points}%" : $"{points}";
    public string Spoken => IsProgress ? $"{Points}% done" : $"{Text} of 100 points";
    public double Angle => (Points ?? 0) * 3.6;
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

    internal Opening Opening => !IsOne || Search is not null ? Opening.APage
        : HasLead || HasButtons || Groups.Count > 0 ? Opening.Here
        : Opening.Nothing;
    public bool IsHome => Kind == PageKind.Home;
    /// <summary>Home with its list beside the score.</summary>
    public bool IsSplit => IsHome && (!IsCalm || Score is { IsProgress: true });
    public bool HasLead => Lead.Length > 0;
    public bool HasButtons => Buttons.Count > 0;

    /// <summary>Home without problems.</summary>
    public bool IsCalm => IsHome && Score is not { IsProgress: true } && Groups.All(g => g.Sign is Tone.Quiet or Tone.Good or Tone.Unknown);

    /// <summary>How high the page is drawn. Home counts only its list, because the score stands beside it.</summary>
    internal double Height => HeaderHeight + Groups.Sum(g => g.Height) + PageSizes.PageEnd;

    private double HeaderHeight => Kind switch
    {
        PageKind.Home => 0,
        PageKind.Hub => PageSizes.HubHeader + (HasLead ? PageSizes.Lead : 0),
        _ => PageSizes.OneHeader + (HasLead ? PageSizes.Lead : 0) + (HasButtons ? PageSizes.Buttons : 0)
    };

    /// <summary>Shortens lists only when the page is higher than the window, and only as far as needed.
    /// The last list pushes nothing away, so it stays whole. On Home it is shortened too, to keep the score in sight.</summary>
    internal void Fit(double room)
    {
        foreach (var group in Groups) group.ShowAll();
        if (room <= 0 || Height <= room) return;
        var longLists = (IsHome ? Groups : Groups.SkipLast(1)).Where(g => g.CanBeShorter).ToList();
        foreach (var group in longLists) group.ShowOnly(Group.Least);

        // What is left of the room goes to the lists in turn, so no list takes it all
        for (var grew = true; grew;)
        {
            grew = false;
            foreach (var group in longLists.Where(g => g.HasMore))
            {
                var before = group.Shown;
                group.ShowOnly(before + 1);
                if (Height <= room) grew = true;
                else group.ShowOnly(before);
            }
        }
    }

    /// <summary>True when a person would see no difference. What a click does is not compared, so actions look up what they need when they run.</summary>
    public bool LooksLike(Page other) =>
        (Kind, Title, Lead, Icon, Score) == (other.Kind, other.Title, other.Lead, other.Icon, other.Score) &&
        ReferenceEquals(Picture, other.Picture) && ReferenceEquals(Search, other.Search) &&
        Buttons.Select(b => (b.Text, b.Role)).SequenceEqual(other.Buttons.Select(b => (b.Text, b.Role))) &&
        (Hint is null ? other.Hint is null : other.Hint is not null && Hint.LooksLike(other.Hint)) &&
        Groups.Count == other.Groups.Count && Groups.Zip(other.Groups).All(g => g.First.LooksLike(g.Second));
}
