using LocalGuard.Core.Logging;
using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.App.ViewModels;

/// <summary>One optional protection as shown on the Security page.</summary>
public sealed record ProtectionRow(ExtraProtection State, ProtectionSetting Setting, bool HasUndo)
{
    public string Title => Setting.Title;
    public string Text => State.IsOn switch
    {
        true => Setting.OnText,
        false => Setting.OffText,
        null => "Microsoft Defender did not answer, so this could not be checked."
    };
    public string MayBreak => $"Good to know: {Setting.MayBreak}";
    public string StateText => State.IsOn switch { true => "On", false => "Off", null => "Unknown" };
    public bool IsOn => State.IsOn == true;
    public bool CanTurnOn => State.IsOn == false;
    public bool CanUndo => IsOn && HasUndo;
}

/// <summary>Switches Windows protections on and puts them back.</summary>
public sealed partial class SecurityViewModel
{
    [ObservableProperty] private bool _selectedCheckCanUndo;
    [ObservableProperty] private bool _hasExtraProtections;

    public ObservableCollection<ProtectionRow> ExtraProtections { get; } = [];

    private void ShowProtections(SecurityPosture posture)
    {
        ViewModelHelpers.ReplaceCollection(ExtraProtections, posture.ExtraProtections
            .Select(state => ProtectionCatalog.Find(state.Id) is { } setting ? new ProtectionRow(state, setting, _db.GetProtectionUndo(state.Id) is not null) : null)
            .OfType<ProtectionRow>());
        HasExtraProtections = ExtraProtections.Count > 0;
        UpdateSelectedCheckUndo();
    }

    private void UpdateSelectedCheckUndo() =>
        SelectedCheckCanUndo = SelectedSecurityCheck is { ProtectionId: { } id, Status: HealthStatus.Healthy } && _db.GetProtectionUndo(id) is not null;

    [RelayCommand]
    private Task TurnOnProtectionAsync(ProtectionRow? row) => row is null ? Task.CompletedTask : TurnOnAsync(row.State.Id, row.State.CurrentValue);

    [RelayCommand]
    private Task UndoProtectionAsync(ProtectionRow? row) => row is null ? Task.CompletedTask : UndoAsync(row.State.Id);

    [RelayCommand]
    private Task UndoSelectedCheckAsync() => SelectedSecurityCheck?.ProtectionId is { } id ? UndoAsync(id) : Task.CompletedTask;

    private Task TurnOnAsync(string id, int? currentValue) => ChangeAsync(id, async setting =>
    {
        // Saved before the change, so a crash in between can never lose the old value
        _db.SaveProtectionUndo(id, currentValue);
        if (!await _runBroker(BrokerActionId.ProtectionTurnOn, id, null, $"Turn on: {setting.Title}")) _db.RemoveProtectionUndo(id);
    });

    private Task UndoAsync(string id) => ChangeAsync(id, async setting =>
    {
        if (_db.GetProtectionUndo(id) is not { } previous) return;
        if (await _runBroker(BrokerActionId.ProtectionUndo, id, previous, $"Undo: {setting.Title}")) _db.RemoveProtectionUndo(id);
    });

    private async Task ChangeAsync(string id, Func<ProtectionSetting, Task> change)
    {
        if (ProtectionCatalog.Find(id) is not { } setting) return;
        try
        {
            await change(setting);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Security", "A protection could not be changed", ex);
            _setShellStatus($"The protection was not changed: {ex.Message}");
        }

        if (_snapshot is not null) ShowProtections(_snapshot.SecurityPosture);
    }
}
