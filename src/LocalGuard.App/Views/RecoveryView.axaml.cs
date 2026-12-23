using LocalGuard.Core.Logging;
using System.Text;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using LocalGuard.App.ViewModels;

namespace LocalGuard.App.Views;

public partial class RecoveryView : UserControl
{
    private const int MaxManifestBytes = 5 * 1024 * 1024;

    public RecoveryView()
    {
        InitializeComponent();
    }

    private async void OnSaveSetupListClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RecoveryViewModel vm || TopLevel.GetTopLevel(this) is not { } window) return;
        if (vm.BuildSetupList() is not { } list)
        {
            vm.ReportSetupList("Scan this PC first, then save its list.");
            return;
        }

        try
        {
            using var file = await window.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions { Title = "Save the setup list", SuggestedFileName = "my-apps", DefaultExtension = "json", FileTypeChoices = [new FilePickerFileType("Setup lists") { Patterns = ["*.json"] }] });
            if (file is null) return;
            await using var stream = await file.OpenWriteAsync();
            stream.SetLength(0);
            await stream.WriteAsync(Encoding.UTF8.GetBytes(list));
            vm.ReportSetupList($"Saved the setup list as {file.Name}. Open it in LocalGuard on the new PC.");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "A setup list could not be saved", ex);
            vm.ReportSetupList($"The list could not be saved: {ex.Message}");
        }
    }

    private async void OnImportManifestClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RecoveryViewModel vm) return;
        IReadOnlyList<IStorageFile>? files = null;
        try
        {
            var topLevel = TopLevel.GetTopLevel(this);
            if (topLevel is null) return;

            files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Open a LocalGuard setup list",
                AllowMultiple = false,
                FileTypeFilter =
                [
                    new FilePickerFileType("Setup lists") { Patterns = ["*.json"] }
                ]
            });

            if (files.Count == 0) return;
            var file = files[0];

            await using var stream = await file.OpenReadAsync();
            using var ms = new MemoryStream();
            var buffer = new byte[16 * 1024];
            var totalBytes = 0;
            while (true)
            {
                var read = await stream.ReadAsync(buffer);
                if (read <= 0) break;
                totalBytes += read;
                if (totalBytes > MaxManifestBytes)
                {
                    vm.ReportSetupList($"'{file.Name}' is larger than 5 MB, so it is not a setup list.");
                    return;
                }
                await ms.WriteAsync(buffer.AsMemory(0, read));
            }

            var json = Encoding.UTF8.GetString(ms.ToArray());
            vm.LoadImportedManifestJson(json, file.Name);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Recovery", "A file could not be imported", ex);
            vm.ReportSetupList($"The list could not be opened: {ex.Message}");
        }
        finally
        {
            if (files is not null)
            {
                foreach (var storageFile in files)
                {
                    storageFile.Dispose();
                }
            }
        }
    }
}
