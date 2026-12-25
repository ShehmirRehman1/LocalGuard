using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LocalGuard.App.Pages;

/// <summary>What a click on a row leads to.</summary>
internal enum Opening
{
    /// <summary>The row says all there is.</summary>
    Nothing,

    /// <summary>One thing, which unfolds below the row.</summary>
    Here,

    /// <summary>A list, or a page to type into. It gets the window for itself.</summary>
    APage
}

/// <summary>One line of a page: a name, what is known about it, and what a person can do.</summary>
public partial class Row(string id, string title) : ObservableObject
{
    /// <summary>What a click on the row unfolded below it, or null.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOpen), nameof(InsideTitle), nameof(HasInsideTitle), nameof(InsideButtons), nameof(FirstButtons), nameof(LastButtons), nameof(HasFirstButtons), nameof(HasLastButtons), nameof(InsideGroups), nameof(InsideLead), nameof(HasInsideLead))]
    private Page? _inside;

    public string Id { get; } = id;
    public string Title { get; } = title;
    public PageIcon? Icon { get; init; }

    /// <summary>The picture of an installed app. Goes before <see cref="Icon"/>.</summary>
    public IImage? Picture { get; init; }
    public string Value { get; init; } = string.Empty;

    /// <summary>One small line below the title that says what it is.</summary>
    public string Note { get; init; } = string.Empty;
    public bool HasNote => Note.Length > 0;
    public Tone Tone { get; init; }

    /// <summary>A bit higher, for what is urgent.</summary>
    public bool IsBig { get; init; }

    /// <summary>How high something is, from 1 to 4, drawn as a meter before the value. 0 draws none.</summary>
    public int Level { get; init; }
    public bool HasLevel => Level > 0;

    /// <summary>The page that a click opens.</summary>
    public string? Path { get; init; }

    /// <summary>What a click opens outside LocalGuard, such as a folder.</summary>
    public Action? Outside { get; init; }

    public RowButton? Button { get; init; }

    /// <summary>For what is on or off. Takes the place of <see cref="Button"/>.</summary>
    public RowSwitch? Switch { get; init; }
    public bool HasSwitch => Switch is not null && !IsBusy;

    /// <summary>What is being done with it right now, or empty.</summary>
    public string Busy { get; init; } = string.Empty;

    public bool HasPicture => Picture is not null || Icon is not null;
    public bool HasValue => Value.Length > 0 && !IsBusy;
    public bool IsBusy => Busy.Length > 0;
    public bool IsDone => Tone == Tone.Good && !IsBusy;
    public bool CanOpen => Path is not null ? Opens is not Opening.Nothing : Outside is not null;

    /// <summary>True when a click unfolds the thing below its row, false when it opens another page.</summary>
    public bool OpensHere => Path is not null && Opens is Opening.Here;
    public bool IsOpen => Inside is not null;

    /// <summary>Its place on the page, so that it is open again when the page is described again.</summary>
    internal string Key { get; set; } = string.Empty;

    /// <summary>The heading above it, which its inside does not have to say again.</summary>
    internal string Under { get; set; } = string.Empty;

    /// <summary>Asked only for rows that are drawn, because the answer describes a page.</summary>
    internal Func<string, Opening>? Asks { get; set; }

    private Opening Opens => Path is null ? Opening.Nothing : Asks?.Invoke(Path) ?? Opening.APage;

    /// <summary>What the thing says about itself, unless the row says the same.</summary>
    public string InsideTitle => Inside is { } page && page.Title.Split(' ').Except($"{Title} {Value}".Replace(',', ' ').Split(' '), StringComparer.OrdinalIgnoreCase).Any() ? page.Title : string.Empty;
    public bool HasInsideTitle => InsideTitle.Length > 0;

    /// <summary>Those of the thing, and the one of the row, which has no room beside the arrow.</summary>
    public IReadOnlyList<PageButton> InsideButtons { get; private set; } = [];

    /// <summary>What helps stands above the facts. What deletes stands below them, so that nobody clicks it first.</summary>
    public IEnumerable<PageButton> FirstButtons => InsideButtons.Where(b => !b.IsDanger);
    public IEnumerable<PageButton> LastButtons => InsideButtons.Where(b => b.IsDanger);
    public bool HasFirstButtons => FirstButtons.Any();
    public bool HasLastButtons => LastButtons.Any();
    public IReadOnlyList<Group> InsideGroups { get; private set; } = [];

    /// <summary>What the thing says first, unless the row says it already.</summary>
    public string InsideLead => Inside is { } page && !IsSaid(page.Lead) ? page.Lead : string.Empty;
    public bool HasInsideLead => InsideLead.Length > 0;

    // A row does one thing: it unfolds, it opens a page, it turns something or it has a button
    public bool ShowsArrow => Opens is Opening.APage && !HasButton;
    public bool ShowsFold => OpensHere && !IsBusy;
    public bool ShowsOutside => Outside is not null && !HasButton;
    public bool HasButton => Button is not null && !IsBusy && !OpensHere;

    /// <summary>What unfolds says its fact in a small line below the name.</summary>
    public bool HasValueBelow => HasValue && OpensHere;
    /// <summary>Inside an unfolded row, where rows are lower, these need more room.</summary>
    public bool IsTwoLines => HasPicture || HasNote || HasValueBelow;
    public bool HasValueBeside => HasValue && !OpensHere;

    partial void OnInsideChanged(Page? value)
    {
        InsideButtons = value is null ? [] : Button is { } own && value.Buttons.All(b => b.Text != own.Text) ? [own.ForAPage(), .. value.Buttons] : value.Buttons;
        InsideGroups = value is null ? [] : [.. value.Groups.Select(g => g.Without(r => (r.IsOnlyAFact && IsSaid(r.Value)) || (r is TextRow && IsSaid(r.Title)))).OfType<Group>()];
    }

    /// <summary>A name and a value, with nothing to click.</summary>
    private bool IsOnlyAFact => GetType() == typeof(Row) && HasValue && Path is null && Outside is null && Button is null && Switch is null;

    /// <summary>Whether the row or its heading has these words already, also as one part of "1.0 → 2.0".</summary>
    private bool IsSaid(string text) => text.TrimEnd('.') is { Length: > 0 } words && new[] { Title, Note, Value, Under }.Concat(Value.Split(" → ")).Concat(Value.Split(", ")).Select(t => t.TrimEnd('.')).Contains(words, StringComparer.OrdinalIgnoreCase);

    /// <summary>For screen readers, which read a row as one thing.</summary>
    public string Spoken => string.Join(", ", new[] { Title, Note, IsBusy ? Busy : Value }.Where(t => t.Length > 0));

    /// <summary>"Update" alone does not say what.</summary>
    public string SpokenButton => $"{Button?.Text} {Title}";

    /// <summary>How high it is drawn.</summary>
    internal virtual double Height => (IsBig ? PageSizes.BigRow : PageSizes.Row) + (Math.Max(0, Math.Ceiling(Note.Length / (double)PageSizes.LettersInANote) - 1) * PageSizes.NoteLine);

    public virtual bool LooksLike(Row other) =>
        GetType() == other.GetType() && (Id, Title, Icon, Value, Note, Tone, Level, IsBig, Path, Busy) == (other.Id, other.Title, other.Icon, other.Value, other.Note, other.Tone, other.Level, other.IsBig, other.Path, other.Busy) &&
        (Inside is null ? other.Inside is null : other.Inside is not null && Inside.LooksLike(other.Inside)) &&
        ReferenceEquals(Picture, other.Picture) && (Button?.Text, Button?.IsReady) == (other.Button?.Text, other.Button?.IsReady) && Switch?.Is == other.Switch?.Is && Outside is null == other.Outside is null;
}

/// <summary>A sentence that may need more than one line, such as a step.</summary>
/// <param name="number">The place of the step, or null.</param>
public sealed class TextRow(string id, string text, int? number = null) : Row(id, text)
{
    public string Number { get; } = number?.ToString() ?? string.Empty;
    public bool HasNumber => Number.Length > 0;
    internal override double Height => Math.Max(PageSizes.Row, PageSizes.TextEdges + (Math.Ceiling(Title.Length / (double)PageSizes.LettersInALine) * PageSizes.TextLine));
}

/// <summary>The button at the end of a row.</summary>
public sealed class RowButton(string text, Func<Task> run)
{
    public string Text { get; } = text;
    public IAsyncRelayCommand Command => field ??= new AsyncRelayCommand(run, () => IsReady);

    /// <summary>False while something else runs.</summary>
    public bool IsReady { get; init; } = true;

    internal PageButton ForAPage() => new(Text, run) { IsReady = IsReady };
}

/// <summary>The switch at the end of a row, for what LocalGuard first asks about or what may fail. When it did not happen, it springs back.</summary>
public sealed partial class RowSwitch : ObservableObject
{
    private readonly AsyncRelayCommand _turn;
    [ObservableProperty] private bool _isOn;

    /// <param name="turn">Turns it the other way.</param>
    public RowSwitch(bool isOn, Func<Task> turn)
    {
        Is = _isOn = isOn;
        _turn = new AsyncRelayCommand(async () =>
        {
            await Task.Yield(); // the switch on the screen has to finish its own change before it can spring back
            try { await turn(); }
            finally { IsOn = Is; }
        });
    }

    /// <summary>What is true on the PC, whatever the switch shows while it is being turned.</summary>
    public bool Is { get; }

    /// <summary>The work of the last turn.</summary>
    internal Task Turning => _turn.ExecutionTask ?? Task.CompletedTask;

    partial void OnIsOnChanged(bool value)
    {
        if (value != Is && !_turn.IsRunning) _turn.Execute(null);
    }
}

/// <summary>A row that turns something on or off at once.</summary>
public sealed partial class SwitchRow(string id, string title, bool isOn, Action<bool> change) : Row(id, title)
{
    [ObservableProperty] private bool _isOn = isOn;

    public override bool LooksLike(Row other) => base.LooksLike(other) && IsOn == ((SwitchRow)other).IsOn;

    partial void OnIsOnChanged(bool value) => change(value);
}

/// <summary>A row that belongs to a selection, such as what to clean.</summary>
public sealed partial class TickRow(string id, string title, bool isTicked, Action<bool> change) : Row(id, title)
{
    [ObservableProperty] private bool _isTicked = isTicked;

    public override bool LooksLike(Row other) => base.LooksLike(other) && IsTicked == ((TickRow)other).IsTicked;

    partial void OnIsTickedChanged(bool value) => change(value);
}

/// <summary>A row with a few answers, of which one counts.</summary>
public sealed partial class ChoiceRow : Row
{
    private readonly Action<string> _change;
    [ObservableProperty] private string _chosen;

    public ChoiceRow(string id, string title, IReadOnlyList<string> options, string chosen, Action<string> change) : base(id, title)
    {
        if (!options.Contains(chosen, StringComparer.Ordinal)) throw new ArgumentException($"\"{chosen}\" is not an answer of {title}.", nameof(chosen));
        Options = options;
        _change = change;
        _chosen = chosen;
    }

    public IReadOnlyList<string> Options { get; }

    public override bool LooksLike(Row other) => base.LooksLike(other) && Chosen == ((ChoiceRow)other).Chosen && Options.SequenceEqual(((ChoiceRow)other).Options, StringComparer.Ordinal);

    // A list that closes can hand back nothing. That is not an answer
    partial void OnChosenChanged(string value)
    {
        if (value is not null) _change(value);
    }
}

/// <summary>One part of a whole, such as the free space of a drive.</summary>
/// <param name="Size">Only its share of all parts counts.</param>
public sealed record BarPart(string Name, string Text, double Size, Tone Tone, bool IsRest = false)
{
    public string Spoken => $"{Name}: {Text}";
}

/// <summary>A bar that shows how a whole is divided, with a legend.</summary>
public sealed class BarRow(string id, IReadOnlyList<BarPart> parts) : Row(id, string.Join(", ", parts.Select(p => p.Spoken)))
{
    public IReadOnlyList<BarPart> Parts { get; } = parts;
    internal override double Height => PageSizes.Bar;
}
