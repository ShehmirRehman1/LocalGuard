namespace LocalGuard.Core.Storage;

/// <summary>Since when a file is on this PC. An unpacked or copied file keeps the older date of its content, so that date alone makes new files look old.</summary>
public static class FileAge
{
    public static DateTime SinceUtc(FileSystemInfo file)
    {
        ArgumentNullException.ThrowIfNull(file);
        return Later(file.CreationTimeUtc, file.LastWriteTimeUtc);
    }

    public static DateTime Later(DateTime made, DateTime changed) => made > changed ? made : changed;
}
