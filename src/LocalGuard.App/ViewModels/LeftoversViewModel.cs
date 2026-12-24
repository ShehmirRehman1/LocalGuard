using LocalGuard.App.Pages;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Uninstall;

namespace LocalGuard.App.ViewModels;

/// <summary>What uninstalled apps left behind, and what was already moved aside.</summary>
public sealed class LeftoversViewModel(UninstallService? service, Shell shell)
{
    private const string NoPermission = "Windows does not ask for permission.";
    private const string OnePermission = "Windows asks for permission once.";
    private readonly HashSet<string> _chosen = new(StringComparer.OrdinalIgnoreCase);

    public event EventHandler? Changed;

    /// <summary>The apps that were removed last, such as "Papyrus" or "3 apps".</summary>
    public string From { get; private set; } = string.Empty;
    public IReadOnlyList<Leftover> Found { get; private set; } = [];
    public IReadOnlyList<SetAsideItem> SetAside { get; private set; } = [];

    public bool IsChosen(Leftover leftover) => _chosen.Contains(leftover.Path);

    public int ChosenCount => _chosen.Count;

    public void Choose(Leftover leftover, bool chosen)
    {
        if (chosen) _chosen.Add(leftover.Path);
        else _chosen.Remove(leftover.Path);
        Tell();
    }

    internal static string Describe(LeftoverKind kind) => kind switch
    {
        LeftoverKind.ProgramFolder => "Program folder",
        LeftoverKind.Shortcut => "Dead shortcut",
        LeftoverKind.RegistrySettings => "Settings in Windows",
        LeftoverKind.EmptyFolder => "Empty folder",
        LeftoverKind.CompatibilitySetting => "Compatibility setting",
        LeftoverKind.FirewallRule => "Firewall rule",
        _ => "Settings and data"
    };

    /// <summary>What it is called. A setting must not look like the program itself.</summary>
    internal static string Name(LeftoverKind kind, string shown) => kind switch
    {
        LeftoverKind.RegistrySettings => $"Registry: {shown}",
        LeftoverKind.CompatibilitySetting => $"Setting for {shown}",
        _ => shown
    };

    internal static string SizeOf(LeftoverKind kind, long? bytes) => kind switch
    {
        not (LeftoverKind.ProgramFolder or LeftoverKind.Settings) => string.Empty,
        _ when bytes is null => "Size unknown",
        _ => SizeText.Of(bytes.Value)
    };

    /// <summary>Lists what these apps left behind. Returns how many things that are.</summary>
    public async Task<int> LookForAsync(IReadOnlyList<RemovableApp> apps, IReadOnlyList<InstalledApplication> installed)
    {
        if (service is null) return 0;
        var found = new List<Leftover>();
        foreach (var app in apps) found.AddRange((await service.FindLeftoversAsync(app, installed)).Where(l => !found.Exists(f => f.Path == l.Path)));
        From = apps.Count == 1 ? apps[0].Name : $"{apps.Count} apps";
        Found = found;
        _chosen.Clear();
        _chosen.UnionWith(found.Where(f => f.IsSafeToSuggest).Select(f => f.Path));
        Tell();
        return found.Count;
    }

    public async Task LoadSetAsideAsync()
    {
        if (service is null) return;
        try
        {
            SetAside = await service.ListSetAsideAsync();
            Tell();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Leftovers", "What was moved aside could not be listed", ex);
        }
    }

    public async Task MoveAsideAsync()
    {
        var chosen = Found.Where(IsChosen).ToList();
        if (service is null || chosen.Count == 0) return;
        var needsAdmin = chosen.Exists(c => c.NeedsAdmin);
        await RunAsync(new ActionConfirmationSpec
        {
            Title = $"Move {PageParts.Count(chosen.Count, "leftover")} aside?",
            Target = $"Left by {From}",
            Safety = needsAdmin ? SafetyClassification.Elevated : SafetyClassification.Routine,
            WhatChanges = string.Join('\n', TextOf("These move to a folder that LocalGuard keeps:", isRule: false).Concat(TextOf("These firewall rules are turned off:", isRule: true))),
            WhatStaysUntouched = "Everything you did not tick. Nothing is deleted, so no space comes free yet.",
            ElevationNote = needsAdmin ? OnePermission : NoPermission,
            AdminPromptNote = needsAdmin ? AdminPrompt.ForHelper() : null,
            UndoNote = "Put Back works until you delete it for good.",
            ConfirmVerb = "Move Aside"
        }, "Moving leftovers aside…", async () =>
        {
            var report = await service.SetAsideAsync(chosen);
            Found = [.. Found.Where(f => !chosen.Contains(f) || report.Problems.Any(p => p.StartsWith($"{f.Shown}: ", StringComparison.Ordinal)))];
            _chosen.IntersectWith(Found.Select(f => f.Path));
            return report.Problems.Count == 0 ? (true, $"{PageParts.Count(report.Done, "leftover")} moved aside.") : (false, $"{report.Done} moved aside, {report.Problems.Count} not. {string.Join(' ', report.Problems)}");
        });

        IEnumerable<string> TextOf(string title, bool isRule) =>
            chosen.Where(c => c.Kind == LeftoverKind.FirewallRule == isRule).Select(c => Name(c.Kind, c.Shown)).ToList() is { Count: > 0 } items ? items.Prepend(title) : [];
    }

    public async Task PutBackAsync(SetAsideItem item)
    {
        if (service is null) return;
        var isRule = item.Info.Kind == LeftoverKind.FirewallRule;
        await RunAsync(new ActionConfirmationSpec
        {
            Title = "Put it back?",
            Target = $"{item.Info.AppName} · {Describe(item.Info.Kind)}",
            Safety = item.NeedsAdmin ? SafetyClassification.Elevated : SafetyClassification.Routine,
            WhatChanges = isRule ? $"This firewall rule is turned on again: {item.Shown}." : $"It goes back to {Name(item.Info.Kind, item.Shown)}.",
            WhatStaysUntouched = "Everything else. If something with the same name is there again, nothing is replaced. The app itself is not installed again.",
            ElevationNote = item.NeedsAdmin ? OnePermission : NoPermission,
            AdminPromptNote = item.NeedsAdmin ? AdminPrompt.ForHelper() : null,
            UndoNote = isRule ? "You can turn the rule off in the settings of Windows Firewall." : "Delete it like any other file or folder.",
            ConfirmVerb = "Put Back"
        }, "Putting it back…", async () => await service.PutBackAsync(item) is { } problem ? (false, problem) : (true, "It is back where it was."));
    }

    public async Task DeleteForGoodAsync(SetAsideItem item)
    {
        if (service is null) return;
        var size = SizeOf(item.Info.Kind, item.Info.SizeBytes);
        await RunAsync(new ActionConfirmationSpec
        {
            Title = "Delete it for good?",
            Target = $"{item.Info.AppName} · {Describe(item.Info.Kind)}",
            Safety = SafetyClassification.Destructive,
            WhatChanges = item.Info.Kind == LeftoverKind.FirewallRule ? $"Deletes this firewall rule: {item.Shown}." : $"Deletes what was in {Name(item.Info.Kind, item.Shown)}{(size.Length > 0 ? $" ({size})" : string.Empty)}.",
            WhatStaysUntouched = "Everything else.",
            ElevationNote = item.NeedsAdmin ? OnePermission : NoPermission,
            AdminPromptNote = item.NeedsAdmin ? AdminPrompt.ForHelper() : null,
            UndoNote = "Cannot be undone. It does not go to the Recycle Bin.",
            ConfirmVerb = "Delete",
            IsDestructive = true
        }, "Deleting…", async () => await service.DeleteForGoodAsync(item) is { } problem ? (false, problem) : (true, "It was deleted."));
    }

    private async Task RunAsync(ActionConfirmationSpec spec, string doing, Func<Task<(bool Succeeded, string Message)>> change)
    {
        if (!await shell.Confirm(spec) || !shell.TryBegin()) return;
        shell.Say(doing);
        try
        {
            var (succeeded, message) = await change();
            await LoadSetAsideAsync();
            shell.HistoryChanged();
            shell.Notify(message, succeeded ? ToastSeverity.Success : ToastSeverity.Warning);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Leftovers", "Leftovers could not be changed", ex);
            shell.Notify($"That did not work: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            Tell();
            shell.End();
        }
    }

    private void Tell() => Changed?.Invoke(this, EventArgs.Empty);
}
