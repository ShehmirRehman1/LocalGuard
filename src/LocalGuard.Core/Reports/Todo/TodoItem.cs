using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

public enum TodoUrgency
{
    FixNow = 0,
    FixSoon = 1,

    /// <summary>Not a problem that was found, but something nobody knows yet.</summary>
    NotChecked = 2
}

/// <summary>What an item is about. Each topic has one picture, which means the same in the app and in the reports.</summary>
public enum TodoIcon
{
    Update,
    Danger,
    Shield,
    Permission,
    Key,
    Chip,
    Web,
    Mail,
    Windows,
    Trash,
    Drive,
    Restart,
    Power,
    Startup,
    Puzzle,
    Warning,
    Path,
    Terminal,
    Twice,
    Apps,
    Network,
    Door,
    Block,
    Router,
    Devices,
    Restore,
    Health,
    List
}

/// <summary>One of the things that an item is about, such as an app or a hole.</summary>
/// <param name="Detail">What is known about it, or empty.</param>
public sealed record TodoThing(string Name, string Detail = "");

/// <summary>One thing for a person to do, with everything needed to do it.</summary>
public sealed record TodoItem
{
    public required string Id { get; init; }
    public required TodoUrgency Urgency { get; init; }
    public required TodoIcon Icon { get; init; }
    public required string Title { get; init; }

    /// <summary>The reason in a few words.</summary>
    public required string Reason { get; init; }

    /// <summary>The reason in full.</summary>
    public required string Why { get; init; }
    public required IReadOnlyList<string> Steps { get; init; }

    /// <summary>All the things it is about, each with what is known about it. <see cref="Why"/> only says how many or why.</summary>
    public IReadOnlyList<TodoThing> Things { get; init; } = [];

    /// <summary>The app it is about, when it is only one. Its own picture then goes before <see cref="Icon"/>.</summary>
    public string? AppName { get; init; }

    /// <summary>Which copy of the app, such as "1.0 → 2.0" or "1.0". Two copies would look the same without it.</summary>
    public string Version { get; init; } = string.Empty;

    /// <summary>What to know before or after, such as how to go back.</summary>
    public string Note { get; init; } = string.Empty;

    /// <summary>Null when LocalGuard cannot help and the steps are in Windows or in another program.</summary>
    public GuidePlace? Place { get; init; }

    /// <summary>The page of Windows that solves it, when LocalGuard cannot.</summary>
    public WindowsHelp? InWindows { get; init; }

    /// <summary>The button that does it in the end, when it is not the one at <see cref="Place"/>. Its permission and undo count.</summary>
    public GuideEntry? LastButton { get; init; }

    /// <summary>The part of the app this belongs to, also when the clicks are somewhere else, such as in Windows.</summary>
    public string? About { get; init; }
    public GuideEntry? MainButton => LastButton ?? Place?.Entry;

    /// <summary>The line to select on that page, or null when there is none to select.</summary>
    public string? RowName { get; init; }
    public string? RowDetail { get; init; }

    /// <summary>The waiting updates that solve it. Empty when it is not about updates that LocalGuard can install.</summary>
    public IReadOnlyList<PendingUpdateItem> Updates { get; init; } = [];
}

/// <param name="Items">Most urgent first.</param>
/// <param name="SmallHints">Found, but not important enough to ask for action.</param>
public sealed record TodoResult(IReadOnlyList<TodoItem> Items, IReadOnlyList<DiagnosticFinding> SmallHints)
{
    public int ToFix => Items.Count(i => i.Urgency != TodoUrgency.NotChecked);
}
