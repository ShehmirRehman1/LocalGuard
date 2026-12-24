using LocalGuard.App.Pages;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

/// <summary>What the parts of the app need from the window: to ask, to say something, and to make sure that only one thing runs at a time.</summary>
public sealed record Shell
{
    /// <summary>Asks before a change. Without a window nobody can agree.</summary>
    public Func<ActionConfirmationSpec, Task<bool>> Confirm { get; init; } = _ => Task.FromResult(false);

    /// <summary>False when something else is running. The person was told then.</summary>
    public Func<bool> TryBegin { get; init; } = () => true;
    public Action End { get; init; } = () => { };

    /// <summary>What is being done right now.</summary>
    public Action<string> Say { get; init; } = _ => { };

    /// <summary>A message in the corner of the window.</summary>
    public Action<string, ToastSeverity> Notify { get; init; } = (_, _) => { };
    public Func<Task> Rescan { get; init; } = () => Task.CompletedTask;
    public Func<Task> LookOnline { get; init; } = () => Task.CompletedTask;
    public Action Stop { get; init; } = () => { };
    public Func<RunningWork?> Work { get; init; } = () => null;

    /// <summary>Asks, runs one action of the administrator helper and scans again.</summary>
    public Func<BrokerActionId, string?, string, Task<bool>> RunAsAdmin { get; init; } = (_, _, _) => Task.FromResult(false);

    /// <summary>Several actions with one permission. It does not ask by itself.</summary>
    public Func<BrokerBatchRequest, Task<BrokerBatchResult>> RunManyAsAdmin { get; init; } = _ => Task.FromResult(new BrokerBatchResult());
    public Action HistoryChanged { get; init; } = () => { };
    public Action<string> OpenPage { get; init; } = _ => { };
}
