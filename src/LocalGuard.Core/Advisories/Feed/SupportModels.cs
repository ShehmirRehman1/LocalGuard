namespace LocalGuard.Core.Advisories.Feed;

/// <summary>Until when the maker fixes security holes in an app.</summary>
public sealed class SupportInfo
{
    /// <summary>Where the dates come from.</summary>
    public string Source { get; set; } = string.Empty;

    /// <summary>What to do when the whole app is over. Null when a newer version line can be suggested instead.</summary>
    public string? Advice { get; set; }
    public List<SupportLine> Lines { get; set; } = [];
}

/// <summary>One version line, such as Python 3.9.</summary>
public sealed class SupportLine
{
    /// <summary>The start of the version number. Empty means every version of the app.</summary>
    public string Line { get; set; } = string.Empty;

    /// <summary>The last day with fixes, or null when no date is known.</summary>
    public DateOnly? EndsOn { get; set; }

    /// <summary>Used only when no date is known.</summary>
    public bool HasEnded { get; set; }
    public bool IsLongTerm { get; set; }

    public bool IsOver(DateOnly today) => EndsOn is { } day ? day < today : HasEnded;
}
