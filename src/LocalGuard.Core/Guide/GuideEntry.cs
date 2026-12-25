using LocalGuard.Core.Models;

namespace LocalGuard.Core.Guide;

public enum GuideEffect
{
    /// <summary>Looks, opens, copies or saves a report. Nothing on the PC works differently afterwards.</summary>
    LooksOnly,
    Changes,
    Deletes
}

/// <summary>Whether Windows asks for administrator permission.</summary>
public enum GuideAdmin
{
    No,
    Maybe,
    Yes
}

/// <summary>One button, switch or menu entry of the app, in plain words.</summary>
/// <param name="Undo">How to go back, or that there is no way back. Null when nothing changes.</param>
public sealed record GuideEntry(string Id, string Screen, string? Tab, string Button, string Purpose, GuideEffect Effect = GuideEffect.LooksOnly, GuideAdmin Admin = GuideAdmin.No, string? Undo = null)
{
    /// <summary>The row has to be opened first. Other buttons are right beside it.</summary>
    public bool IsBehindTheRow { get; init; }

    /// <summary>A switch and not a button. <see cref="Button"/> then says which way.</summary>
    public bool IsSwitch => Button is ButtonNames.TurnOn or ButtonNames.TurnOff;

    /// <summary>What the administrator helper does for this button.</summary>
    public IReadOnlyList<BrokerActionId> Actions { get; init; } = [];

    /// <summary>Where it is, such as "Updates → Apps".</summary>
    public string Place => AppGuide.PlaceOf(Screen, Tab);
}

/// <param name="Key">What the app calls the tab inside.</param>
public sealed record GuideTab(string Name, string Key, string Purpose);

/// <param name="Key">What the app calls the page inside.</param>
public sealed record GuideScreen(string Name, string Key, string Purpose, IReadOnlyList<GuideTab> Tabs);

/// <summary>Where a person goes next. Without an entry there is no button that solves it.</summary>
public sealed record GuidePlace(string Screen, string? Tab = null, GuideEntry? Entry = null)
{
    public string Text => AppGuide.PlaceOf(Screen, Tab);

    /// <summary>Null for a place outside LocalGuard, such as the Windows settings.</summary>
    public GuideScreen? AppScreen => AppGuide.Screens.FirstOrDefault(s => s.Name == Screen);

    /// <summary>What the app calls the page, such as "updates/auto". Null for a place outside LocalGuard.</summary>
    public string? Path => Page ?? (AppScreen is not { } screen ? null : screen.Tabs.FirstOrDefault(t => t.Name == Tab) is { } tab ? $"{screen.Key}/{tab.Key}" : screen.Key);

    /// <summary>For a list that only some PCs have, such as the updates of one source. The guide does not name those.</summary>
    public string? Page { get; init; }

    public static GuidePlace To(GuideEntry entry) => new(entry.Screen, entry.Tab, entry);
}
