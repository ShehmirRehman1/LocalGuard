using System.Text;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Logging;

namespace LocalGuard.App.Views;

/// <summary>Opens and saves files that the person chooses.</summary>
/// <param name="tell">Says what went wrong.</param>
public sealed class FilePicker(TopLevel window, Action<string> tell) : IFilePicker
{
    private const int MostBytes = 5 * 1024 * 1024;

    public async Task<ChosenFile?> OpenAsync(FileChoice choice)
    {
        ArgumentNullException.ThrowIfNull(choice);
        try
        {
            var files = await window.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = choice.Title, AllowMultiple = false, FileTypeFilter = [KindOf(choice)] });
            if (files.Count == 0) return null;
            using var file = files[0];
            await using var stream = await file.OpenReadAsync();
            var content = new byte[MostBytes + 1];
            var length = await stream.ReadAtLeastAsync(content, content.Length, throwOnEndOfStream: false);
            if (length <= MostBytes) return new ChosenFile(file.Name, Encoding.UTF8.GetString(content, 0, length).TrimStart('\uFEFF'));
            tell($"{file.Name} is larger than 5 MB, so it was not opened.");
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Files", "A file could not be opened", ex);
            tell($"The file could not be opened: {ex.Message}");
        }

        return null;
    }

    public async Task<string?> SaveAsync(FileChoice choice, byte[] content)
    {
        ArgumentNullException.ThrowIfNull(choice);
        try
        {
            using var file = await window.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions { Title = choice.Title, SuggestedFileName = choice.Name, DefaultExtension = choice.Extension, FileTypeChoices = [KindOf(choice)] });
            if (file is null) return null;
            await using var stream = await file.OpenWriteAsync();
            stream.SetLength(0);
            await stream.WriteAsync(content);
            return file.Name;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Files", "A file could not be saved", ex);
            tell($"The file could not be saved: {ex.Message}");
            return null;
        }
    }

    private static FilePickerFileType KindOf(FileChoice choice) => new(choice.Kind) { Patterns = [$"*.{choice.Extension}"] };
}
