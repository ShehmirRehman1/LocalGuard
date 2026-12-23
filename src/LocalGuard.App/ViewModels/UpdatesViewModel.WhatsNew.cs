using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App.ViewModels;

/// <summary>The maker's words about a new version, read when the person asks for them.</summary>
public sealed partial class UpdatesViewModel
{
    [ObservableProperty] private string _whatsNewText = string.Empty;
    [ObservableProperty] private string? _whatsNewPage;
    [ObservableProperty] private bool _canReadWhatsNew;

    internal Func<PendingUpdateItem, CancellationToken, Task<WhatsNew>> ReadWhatsNew { get; set; } = WhatsNewReader.ReadAsync;

    partial void OnSelectedPlanItemChanged(MaintenancePlanItem? value)
    {
        WhatsNewText = string.Empty;
        WhatsNewPage = null;
        CanReadWhatsNew = WhatsNewReader.CanRead(value?.Update.Source);
    }

    [RelayCommand]
    private async Task ShowWhatsNewAsync(PendingUpdateItem? item)
    {
        if (item is null) return;
        CanReadWhatsNew = false;
        WhatsNewText = "Asking for the release notes…";
        var found = await ReadWhatsNew(item, CancellationToken.None);
        if (SelectedPlanItem?.Update != item) return; // another update was chosen in the meantime

        WhatsNewPage = found.Page;
        CanReadWhatsNew = found.Problem is not null;
        WhatsNewText = found switch
        {
            { Problem: { } problem } => problem,
            { Text: { } text } => text,
            { Page: not null } => "The maker describes this version on a web page.",
            _ => "The maker gave no release notes for this version."
        };
    }

    [RelayCommand]
    private void OpenWhatsNewPage()
    {
        if (!ShellLauncher.OpenHttpsUrl(WhatsNewPage, out var error)) Notify(error ?? "This page could not be opened.", ToastSeverity.Info);
    }
}
