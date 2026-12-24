namespace LocalGuard.App.ViewModels;

/// <summary>Windows' own dialogs for opening and saving a file.</summary>
public interface IFilePicker
{
    /// <summary>Null when nothing was chosen or the file could not be read. The person was told then.</summary>
    Task<ChosenFile?> OpenAsync(FileChoice choice);

    /// <summary>The name of the saved file, or null.</summary>
    Task<string?> SaveAsync(FileChoice choice, byte[] content);
}
