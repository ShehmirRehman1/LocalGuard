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
                Title = "Import LocalGuard Workstation Manifest (.json)",
                AllowMultiple = false,
                FileTypeFilter =
                [
                    new FilePickerFileType("JSON Manifests") { Patterns = ["*.json"] }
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
                    vm.ReportImportError($"Manifest '{file.Name}' exceeds the 5 MB safety limit.");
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
            vm.ReportImportError(ex.Message);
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
