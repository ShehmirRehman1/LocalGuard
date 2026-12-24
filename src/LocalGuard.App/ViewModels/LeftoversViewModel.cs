using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.App.Converters;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Uninstall;

namespace LocalGuard.App.ViewModels;

public sealed partial class LeftoverRow(Leftover leftover) : ObservableObject
{
    public Leftover Leftover { get; } = leftover;
    public string Path => LeftoversViewModel.Name(Leftover.Kind, Leftover.Shown);
    public string What => LeftoversViewModel.Describe(Leftover.Kind);
    public string Size => LeftoversViewModel.SizeText(Leftover.Kind, Leftover.SizeBytes);

    [ObservableProperty] private bool _isChosen = leftover.IsSafeToSuggest;
}

public sealed class SetAsideRow(SetAsideItem item)
{
    public SetAsideItem Item { get; } = item;
    public string Title => $"{Item.Info.AppName} · {LeftoversViewModel.Describe(Item.Info.Kind)}";
    public string Path => LeftoversViewModel.Name(Item.Info.Kind, Item.Shown);
    public bool IsRule => Item.Info.Kind == LeftoverKind.FirewallRule;
    public string When => $"{(IsRule ? "Turned off" : "Moved aside")} {Details.When(Item.Info.SetAsideUtc)}";
    public string Size => LeftoversViewModel.SizeText(Item.Info.Kind, Item.Info.SizeBytes);
}

/// <summary>What uninstalled apps left behind, and what was already moved aside.</summary>
public sealed partial class LeftoversViewModel(
    UninstallService service,
    Func<ActionConfirmationSpec, Task<bool>> confirm,
    Func<bool> tryAcquireBusy,
    Action releaseBusy,
    Action<string, ToastSeverity> notify,
    Action onHistoryChanged) : ObservableObject
{
    private const string OwnRights = "Runs with your normal permissions.";
    private const string AdminRights = "Requires Windows Admin permission (1 prompt).";

    [ObservableProperty] private string _foundTitle = "LEFT BEHIND";
    [ObservableProperty] private string _foundText = "After you uninstall an app, LocalGuard looks for what it left behind and lists it here.";
    [ObservableProperty] private string _tabLabel = TabNames.Leftovers;
    [ObservableProperty] private bool _hasFound;
    [ObservableProperty] private bool _hasSetAside;
    private string _appName = string.Empty;

    public ObservableCollection<LeftoverRow> Found { get; } = [];
    public ObservableCollection<SetAsideRow> SetAside { get; } = [];

    internal static string Describe(LeftoverKind kind) => kind switch
    {
        LeftoverKind.ProgramFolder => "Program folder",
        LeftoverKind.Shortcut => "Shortcut that leads nowhere",
        LeftoverKind.RegistrySettings => "Settings in the Windows registry",
        LeftoverKind.EmptyFolder => "Empty folder",
        LeftoverKind.CompatibilitySetting => "Compatibility setting for a program that is gone",
        LeftoverKind.FirewallRule => "Firewall rule for a program that is gone",
        _ => "Settings and data. May hold accounts, saved games or your own files."
    };

    /// <summary>What it is called. A setting must not look like the program itself.</summary>
    internal static string Name(LeftoverKind kind, string shown) => kind switch
    {
        LeftoverKind.RegistrySettings => $"Registry: {shown}",
        LeftoverKind.CompatibilitySetting => $"Setting for {shown}",
        _ => shown
    };

    internal static string SizeText(LeftoverKind kind, long? bytes) => kind switch
    {
        not (LeftoverKind.ProgramFolder or LeftoverKind.Settings) => string.Empty,
        _ when bytes is null => "Size unknown",
        _ => MbToHumanSizeConverter.FormatMb(bytes.Value / 1024.0 / 1024.0)
    };

    /// <summary>Lists what these apps left behind. Returns how many things that are.</summary>
    public async Task<int> LookForAsync(IReadOnlyList<RemovableApp> apps, IReadOnlyList<InstalledApplication> installed)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var found = new List<Leftover>();
        foreach (var app in apps) found.AddRange((await service.FindLeftoversAsync(app, installed)).Where(l => !found.Exists(f => f.Path == l.Path)));
        _appName = apps.Count == 1 ? apps[0].Name : $"{apps.Count} apps";
        ViewModelHelpers.ReplaceCollection(Found, found.Select(f => new LeftoverRow(f)));
        FoundTitle = $"LEFT BEHIND BY {_appName.ToUpperInvariant()}";
        FoundText = found.Count == 0
            ? $"Nothing with the name of {_appName} was found in the usual places."
            : "Only things that clearly belonged to it are listed. Settings are not ticked, because they may hold something you want to keep.";
        UpdateLabels();
        return found.Count;
    }

    public async Task LoadSetAsideAsync()
    {
        ViewModelHelpers.ReplaceCollection(SetAside, (await service.ListSetAsideAsync()).Select(i => new SetAsideRow(i)));
        UpdateLabels();
    }

    [RelayCommand]
    private async Task MoveAsideAsync()
    {
        var chosen = Found.Where(f => f.IsChosen).Select(f => f.Leftover).ToList();
        if (chosen.Count == 0)
        {
            notify("Tick at least one item first.", ToastSeverity.Info);
            return;
        }

        var needsAdmin = chosen.Exists(c => c.NeedsAdmin);
        await RunAsync(new ActionConfirmationSpec
        {
            Title = "Move Leftovers Aside",
            Target = $"{chosen.Count} item(s) of {_appName}",
            Safety = needsAdmin ? SafetyClassification.Elevated : SafetyClassification.Routine,
            WhatChanges = string.Join('\n', TextOf("These move to a folder that LocalGuard keeps:", isRule: false).Concat(TextOf("These firewall rules are turned off:", isRule: true))),
            WhatStaysUntouched = "Everything you did not tick. Nothing is deleted, so no space is freed yet.",
            ElevationNote = needsAdmin ? AdminRights : OwnRights,
            AdminPromptNote = needsAdmin ? AdminPrompt.ForHelper() : null,
            UndoNote = "Reversible. Use Put Back at any time, until you delete it for good.",
            ConfirmVerb = "Move Aside"
        }, async () =>
        {
            var report = await service.SetAsideAsync(chosen);
            foreach (var row in Found.Where(f => chosen.Contains(f.Leftover) && !report.Problems.Any(p => p.StartsWith($"{f.Leftover.Shown}: ", StringComparison.Ordinal))).ToList()) Found.Remove(row);
            return report.Problems.Count == 0 ? (true, $"{report.Done} item(s) moved aside.") : (false, $"{report.Done} moved aside, {report.Problems.Count} not. {string.Join(' ', report.Problems)}");
        });

        IEnumerable<string> TextOf(string title, bool isRule) =>
            chosen.Where(c => c.Kind == LeftoverKind.FirewallRule == isRule).Select(c => Name(c.Kind, c.Shown)).ToList() is { Count: > 0 } items ? items.Prepend(title) : [];
    }

    [RelayCommand]
    private Task PutBackAsync(SetAsideRow? row) => row is null ? Task.CompletedTask : RunAsync(new ActionConfirmationSpec
    {
        Title = "Put Back",
        Target = row.Title,
        Safety = row.Item.NeedsAdmin ? SafetyClassification.Elevated : SafetyClassification.Routine,
        WhatChanges = row.IsRule ? $"This firewall rule is turned on again: {row.Path}." : $"It goes back to {row.Path}.",
        WhatStaysUntouched = "Everything else. If something with the same name is there again, nothing is replaced. The app itself is not installed again.",
        ElevationNote = row.Item.NeedsAdmin ? AdminRights : OwnRights,
        AdminPromptNote = row.Item.NeedsAdmin ? AdminPrompt.ForHelper() : null,
        UndoNote = row.IsRule ? "You can turn the rule off in the Windows firewall settings." : "It becomes a normal file or folder again.",
        ConfirmVerb = "Put Back"
    }, async () => await service.PutBackAsync(row.Item) is { } problem ? (false, problem) : (true, "It is back where it was."));

    [RelayCommand]
    private Task DeleteForGoodAsync(SetAsideRow? row) => row is null ? Task.CompletedTask : RunAsync(new ActionConfirmationSpec
    {
        Title = "Delete for Good",
        Target = row.Title,
        Safety = SafetyClassification.Destructive,
        WhatChanges = row.IsRule ? $"Deletes this firewall rule: {row.Path}." : $"Deletes what was in {row.Path}{(row.Size.Length > 0 ? $" ({row.Size})" : string.Empty)}.",
        WhatStaysUntouched = "Everything else.",
        ElevationNote = row.Item.NeedsAdmin ? AdminRights : OwnRights,
        AdminPromptNote = row.Item.NeedsAdmin ? AdminPrompt.ForHelper() : null,
        UndoNote = "This cannot be undone. It does not go to the Recycle Bin.",
        ConfirmVerb = "Delete for Good",
        IsDestructive = true
    }, async () => await service.DeleteForGoodAsync(row.Item) is { } problem ? (false, problem) : (true, "It was deleted."));

    private async Task RunAsync(ActionConfirmationSpec spec, Func<Task<(bool Succeeded, string Message)>> change)
    {
        if (!await confirm(spec) || !tryAcquireBusy()) return;
        try
        {
            var (succeeded, message) = await change();
            notify(message, succeeded ? ToastSeverity.Success : ToastSeverity.Warning);
            await LoadSetAsideAsync();
            onHistoryChanged();
        }
        finally
        {
            releaseBusy();
        }
    }

    private void UpdateLabels()
    {
        HasFound = Found.Count > 0;
        HasSetAside = SetAside.Count > 0;
        TabLabel = Found.Count > 0 ? $"{TabNames.Leftovers} ({Found.Count})" : TabNames.Leftovers;
    }
}
