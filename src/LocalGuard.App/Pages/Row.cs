using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace LocalGuard.App.Pages;

/// <summary>One line of a page: a name, what is known about it, and what a person can do.</summary>
public partial class Row(string id, string title) : ObservableObject
{
    public string Id { get; } = id;
    public string Title { get; } = title;
    public PageIcon? Icon { get; init; }

    /// <summary>The picture of an installed app. Goes before <see cref="Icon"/>.</summary>
    public IImage? Picture { get; init; }
    public string Value { get; init; } = string.Empty;
    public Tone Tone { get; init; }

    /// <summary>A bit higher, for what is urgent.</summary>
    public bool IsBig { get; init; }

    /// <summary>The page that a click opens.</summary>
    public string? Path { get; init; }

    /// <summary>What a click opens outside LocalGuard, such as a folder.</summary>
    public Action? Outside { get; init; }

    public RowButton? Button { get; init; }

    /// <summary>What is being done with it right now, or empty.</summary>
    public string Busy { get; init; } = string.Empty;

    public bool HasPicture => Picture is not null || Icon is not null;
    public bool HasValue => Value.Length > 0 && !IsBusy;
    public bool IsBusy => Busy.Length > 0;
    public bool IsDone => Tone == Tone.Good && !IsBusy;
    public bool CanOpen => Path is not null || Outside is not null;

    // Beside a button the arrow would be one sign too many
    public bool ShowsArrow => Path is not null && !HasButton;
    public bool ShowsOutside => Outside is not null && !HasButton;
    public bool HasButton => Button is not null && !IsBusy;

    /// <summary>For screen readers, which read a row as one thing.</summary>
    public string Spoken => string.Join(", ", new[] { Title, IsBusy ? Busy : Value }.Where(t => t.Length > 0));

    /// <summary>"Update" alone does not say what.</summary>
    public string SpokenButton => $"{Button?.Text} {Title}";

    public virtual bool LooksLike(Row other) =>
        GetType() == other.GetType() && (Id, Title, Icon, Value, Tone, IsBig, Path, Busy) == (other.Id, other.Title, other.Icon, other.Value, other.Tone, other.IsBig, other.Path, other.Busy) &&
        ReferenceEquals(Picture, other.Picture) && Button?.Text == other.Button?.Text && Outside is null == other.Outside is null;
}

/// <summary>A sentence that may need more than one line, such as a step.</summary>
/// <param name="number">The place of the step, or null.</param>
public sealed class TextRow(string id, string text, int? number = null) : Row(id, text)
{
    public string Number { get; } = number?.ToString() ?? string.Empty;
    public bool HasNumber => Number.Length > 0;
}

/// <summary>The button at the end of a row.</summary>
public sealed class RowButton(string text, Func<Task> run)
{
    public string Text { get; } = text;
    public IAsyncRelayCommand Command { get; } = new AsyncRelayCommand(run);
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
}

/// <summary>A row to type into, with the button that uses what was typed.</summary>
public sealed partial class InputRow(string id, string title, string text, Action<string> change, RowButton button) : Row(id, title)
{
    [ObservableProperty] private string _text = text;

    /// <summary>What was typed is not compared, so a page that is described again does not disturb the typing.</summary>
    public RowButton Use { get; } = button;

    partial void OnTextChanged(string value) => change(value ?? string.Empty);
}
