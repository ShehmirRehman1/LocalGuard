using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LocalGuard.App.Pages;

/// <summary>How high things are drawn, so that a page knows what fits before it is drawn. A test compares them with the real heights.</summary>
internal static class PageSizes
{
    public const double Row = 68;
    public const double BigRow = 78;
    public const double Bar = 98;
    public const double Heading = 60;
    public const double AroundRows = 10;
    public const double MoreButton = 63;
    public const double Footer = 36;
    public const double GroupGap = 28;
    public const double HubHeader = 124;
    public const double OneHeader = 264;
    public const double Lead = 34;
    public const double Buttons = 78;
    public const double PageEnd = 48;

    public const double TextLine = 26;
    public const double TextEdges = 36;
    public const int LettersInALine = 90;
    public const double NoteLine = 18;
    public const int LettersInANote = 100;
    public const double AroundShape = 34;
    public const double ShapeLine = 32;
    public const double FactLine = 62;
    public const double LinkLine = 34;
}

/// <summary>Rows that belong together, on one surface with their heading.</summary>
public sealed partial class Group : ObservableObject
{
    /// <summary>So many rows still say what a list is about.</summary>
    internal const int Least = 4;

    /// <summary>More rows than this are slow to draw and nobody reads them in one go.</summary>
    internal const int AtOnce = 100;

    private readonly IReadOnlyList<Row> _rows;

    public Group(string heading, IEnumerable<Row> rows)
    {
        Heading = heading;
        _rows = [.. rows];
        if (_rows.Count == 0) throw new ArgumentException($"{heading} has no rows.", nameof(rows));
        if (_rows.Select(r => r.Id).Distinct(StringComparer.Ordinal).Count() != _rows.Count) throw new ArgumentException($"Two rows of {heading} have the same id.", nameof(rows));
        if (_rows.Any(r => r.Switch is not null && (r.Path ?? (object?)r.Outside) is not null)) throw new ArgumentException($"A row of {heading} is a switch and also opens something.", nameof(rows));
        foreach (var row in _rows) row.In = this;
        Shown = Math.Min(_rows.Count, AtOnce);
    }

    public string Heading { get; }
    internal IReadOnlyList<Row> All => _rows;
    public int Count => _rows.Count;
    public bool HasHeading => Heading.Length > 0;

    /// <summary>The small sign before the heading. Quiet shows none.</summary>
    public Tone Sign { get; init; }

    /// <summary>At the end of the heading, such as how many there are.</summary>
    public string Detail { get; init; } = string.Empty;

    /// <summary>One small line below the group.</summary>
    public string Footer { get; init; } = string.Empty;
    public bool HasFooter => Footer.Length > 0;

    /// <summary>True when one of its rows unfolds.</summary>
    internal bool HasFolds => _hasFolds ??= Visible.Any(r => r.OpensHere);
    private bool? _hasFolds;

    /// <summary>Short points, side by side in two columns.</summary>
    public bool IsPoints { get; init; }

    /// <summary>Facts about the thing itself, side by side.</summary>
    public bool IsFacts => !IsPoints && !HasHeading && _rows.All(r => r.IsOnlyAFact && !r.HasNote);

    /// <summary>A list of names with one fact each, in two columns.</summary>
    public bool IsPairs => !IsPoints && HasHeading && _rows.All(r => r.IsOnlyAFact && !r.HasNote);

    /// <summary>Ways out of the app, as small buttons in one line.</summary>
    public bool IsLinks => _rows.All(r => r.Outside is not null && !r.HasNote && !r.HasPicture && (!r.HasValue || r.Tone == Tone.Bad));

    /// <summary>Steps and sentences, close together.</summary>
    public bool IsWords => !IsPoints && _rows.All(r => r is TextRow);

    /// <summary>Only names, side by side. What is fine needs no sentence: who wants one holds the mouse over the name.</summary>
    public bool IsNames => HasHeading && _rows.All(r => r.IsOnlyAName && (Sign == Tone.Good || !r.HasNote));
    public bool IsRows => !IsPoints && !IsWords && !IsFacts && !IsPairs && !IsLinks && !IsNames;

    /// <summary>How many rows are enough to begin with.</summary>
    public int First { get => Shown; init => ShowOnly(value); }

    /// <summary>Only says whether the thing of its page is on.</summary>
    internal bool IsSwitch => _rows.Count > 0 && _rows.All(r => r.Switch is not null) && Heading.Length == 0;

    /// <summary>How many rows are drawn. The page decides that by the room it has, see <see cref="Page.Fit"/>.</summary>
    internal int Shown { get; private set; }

    /// <summary>How many rows a person asked for with "Show more". 0 when nobody asked.</summary>
    internal int Asked { get; private set; }

    /// <summary>One hidden row is no reason for a click. What can be chosen is never hidden, as a person would not know that it exists.</summary>
    internal bool CanBeShorter => Asked == 0 && IsRows && _rows.Count > Least + 1 && !_rows.Any(r => r is SwitchRow or ChoiceRow);
    public bool HasMore => Shown < _rows.Count;
    public string MoreText => $"Show {Math.Min(_rows.Count - Shown, AtOnce)} More";
    public IEnumerable<Row> Visible => _rows.Take(Shown);

    internal double Height => PageSizes.GroupGap + PageSizes.AroundRows + (HasHeading ? PageSizes.Heading : 0) + (HasMore ? PageSizes.MoreButton : 0) + (HasFooter ? PageSizes.Footer : 0) + RowsHeight;

    private double RowsHeight =>
        IsRows ? Visible.Sum(r => r.Height)
        : PageSizes.AroundShape + (IsFacts ? Lines(Shown, 4) * PageSizes.FactLine : IsLinks ? PageSizes.LinkLine : IsWords ? Visible.Sum(r => Math.Ceiling(r.Title.Length / (double)PageSizes.LettersInALine) * PageSizes.ShapeLine) : Lines(Shown, 2) * PageSizes.ShapeLine);

    private static double Lines(int things, int beside) => Math.Ceiling(things / (double)beside);

    /// <summary>The group without some rows, or null when none is left.</summary>
    internal Group? Without(Predicate<Row> isLeftOut) =>
        !_rows.Any(r => isLeftOut(r)) ? this : _rows.Where(r => !isLeftOut(r)).ToList() is { Count: > 0 } left ? new Group(Heading, left) { Sign = Sign, Detail = Detail, Footer = Footer, IsPoints = IsPoints, First = First } : null;

    public bool LooksLike(Group other) =>
        (Heading, Sign, Detail, Footer, IsPoints) == (other.Heading, other.Sign, other.Detail, other.Footer, other.IsPoints) &&
        _rows.Count == other._rows.Count && _rows.Zip(other._rows).All(r => r.First.LooksLike(r.Second));

    internal void ShowAll() => Show(Math.Max(Asked, AtOnce));

    internal void ShowOnly(int rows) => Show(rows + 1 >= _rows.Count ? _rows.Count : rows);

    /// <summary>What a person asked for before, when the page is described again.</summary>
    internal void Ask(int rows)
    {
        Asked = rows;
        ShowAll();
    }

    [RelayCommand]
    private void ShowMore() => Ask(Shown < AtOnce ? AtOnce : Shown + AtOnce);

    private void Show(int rows)
    {
        var shown = Math.Min(rows, _rows.Count);
        if (shown == Shown) return;
        Shown = shown;
        OnPropertyChanged(nameof(HasMore));
        OnPropertyChanged(nameof(MoreText));
        OnPropertyChanged(nameof(Visible));
    }
}
