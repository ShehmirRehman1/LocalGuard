using LocalGuard.App.Pages;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>What the parts of the app need from the window: to ask, to say something, and to make sure that only one thing runs at a time.</summary>
public sealed record Shell
{
    /// <summary>Asks before a change. Without a window nobody can agree.</summary>
    public Func<Question, Task<bool>> Confirm { get; init; } = _ => Task.FromResult(false);

    /// <summary>False when something else is running. The person was told then.</summary>
    public Func<bool> TryBegin { get; init; } = () => true;
    public Action End { get; init; } = () => { };

    /// <summary>What is being done right now.</summary>
    public Action<string> Say { get; init; } = _ => { };

    /// <summary>A message in the corner of the window.</summary>
    public Action<string, ToastSeverity> Notify { get; init; } = (_, _) => { };

    /// <summary>A message about a page, by its path. A click on it opens the page.</summary>
    public Action<string, ToastSeverity, string> NotifyAbout { get; init; } = (_, _, _) => { };

    /// <summary>What the Scan button does.</summary>
    public Func<Task> Scan { get; init; } = () => Task.CompletedTask;

    /// <summary>Scans again after a change, as the last part of the same work. Only between <see cref="TryBegin"/> and <see cref="End"/>.</summary>
    public Func<Task> Rescan { get; init; } = () => Task.CompletedTask;
    public Func<Task> LookOnline { get; init; } = () => Task.CompletedTask;
    public Action Stop { get; init; } = () => { };
    public Func<RunningWork?> Work { get; init; } = () => null;

    /// <summary>Asks, runs one action of the administrator helper and scans again.</summary>
    public Func<BrokerActionId, string?, string, Task<BrokerResult>> RunAsAdmin { get; init; } = (_, _, _) => Task.FromResult(new BrokerResult());

    /// <summary>Several actions with one permission. It does not ask by itself.</summary>
    public Func<BrokerBatchRequest, Task<BrokerBatchResult>> RunManyAsAdmin { get; init; } = _ => Task.FromResult(new BrokerBatchResult());

    /// <summary>Lets the person choose a file and reads it. Null when nothing was chosen. The person was told when it could not be read.</summary>
    public Func<FileChoice, Task<ChosenFile?>> OpenFile { get; init; } = _ => Task.FromResult<ChosenFile?>(null);

    /// <summary>Lets the person choose where to save. Returns the name of the file, or null when it was not saved.</summary>
    public Func<FileChoice, byte[], Task<string?>> SaveFile { get; init; } = (_, _) => Task.FromResult<string?>(null);

    /// <summary>Whether the person wants to see hole numbers, registry values and the like.</summary>
    public Func<bool> ShowsTechnicalDetails { get; init; } = () => true;
    public Action HistoryChanged { get; init; } = () => { };
    public Action<string> OpenPage { get; init; } = _ => { };

    /// <summary>Opens a page of Windows, such as the startup apps. Says so when that is not possible.</summary>
    public Action<WindowsPage> OpenWindows { get; init; } = _ => { };

    /// <summary>Scans again after work that has already ended.</summary>
    public async Task LookAgainAsync()
    {
        if (!TryBegin()) return;
        try
        {
            await Rescan();
        }
        finally
        {
            End();
        }
    }
}

/// <summary>What the window for choosing a file shows.</summary>
/// <param name="Name">Suggested when saving.</param>
/// <param name="Kind">Such as "Lists of apps".</param>
public sealed record FileChoice(string Title, string Name, string Extension, string Kind);

public sealed record ChosenFile(string Name, string Text);
