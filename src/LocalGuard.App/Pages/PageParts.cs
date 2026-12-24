using LocalGuard.App.ViewModels;

namespace LocalGuard.App.Pages;

/// <summary>Small helpers that every part of the app describes its pages with.</summary>
internal static class PageParts
{
    /// <summary>Adds the group unless it would be empty.</summary>
    public static void AddGroup(this List<Group> groups, string heading, IEnumerable<Row> rows, Tone sign = Tone.Quiet, int most = 0, string footer = "", string detail = "")
    {
        var all = rows.ToList();
        if (all.Count > 0) groups.Add(new Group(heading, all) { Sign = sign, Most = most, Footer = footer, Detail = detail });
    }

    /// <summary>While something runs, its Stop button takes the place of all others.</summary>
    public static IReadOnlyList<PageButton> Buttons(this Shell shell, params PageButton?[] buttons) => shell.Work() switch
    {
        null => [.. buttons.OfType<PageButton>()],
        { CanStop: true } => [new PageButton(StopText, shell.Stop, ButtonRole.Second)],
        _ => []
    };

    public const string StopText = "Stop";

    /// <summary>What is running goes before what the page would say.</summary>
    public static string Lead(this Shell shell, string text) => shell.Work()?.Text ?? text;

    /// <summary>A row button that is gone while something runs.</summary>
    public static RowButton? RowButton(this Shell shell, string text, Func<Task> run) => shell.Work() is null ? new RowButton(text, run) : null;

    /// <summary>"1 app", "2 apps".</summary>
    public static string Count(int count, string one, string? many = null) => count == 1 ? $"1 {one}" : $"{count} {many ?? one + "s"}";

    public static Row Fact(string title, string value, Tone tone = Tone.Quiet) => new(title, title) { Value = value, Tone = tone };

    /// <summary>Opens a page on the internet. Says so when that is not possible.</summary>
    public static Row Web(this Shell shell, string id, string title, string url) => new(id, title)
    {
        Outside = () =>
        {
            if (!ShellLauncher.OpenHttpsUrl(url, out var error)) shell.Notify(error ?? "This page could not be opened.", ToastSeverity.Info);
        }
    };

    /// <summary>Opens a folder of this PC in Explorer. Says so when that is not possible.</summary>
    public static Row Folder(this Shell shell, string id, string title, string folder) => new(id, title)
    {
        Outside = () =>
        {
            if (!ShellLauncher.OpenLocalPath(folder, folder, mustBeDirectory: true, out var error)) shell.Notify(error ?? "This folder could not be opened.", ToastSeverity.Warning);
        }
    };

    /// <summary>For something that was solved or removed while its page was open.</summary>
    public static Page Gone(string title, string lead) => new() { Kind = PageKind.One, Icon = PageIcon.Protected, Title = title, Lead = lead };
}
