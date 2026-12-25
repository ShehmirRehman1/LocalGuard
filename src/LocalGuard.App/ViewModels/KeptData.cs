namespace LocalGuard.App.ViewModels;

/// <summary>One file or folder in the data folder of LocalGuard.</summary>
/// <param name="Files">What is inside, newest first. A file has only itself.</param>
public sealed record KeptData(string Name, IReadOnlyList<KeptFile> Files)
{
    public long Bytes => Files.Sum(f => f.Bytes);

    /// <summary>Everything at the top of the folder. The database writes into three files, which belong together.</summary>
    public static IReadOnlyList<KeptData> Read(string folder)
    {
        if (!Directory.Exists(folder)) return [];
        var root = new DirectoryInfo(folder);
        return
        [
            .. root.EnumerateFiles().GroupBy(f => f.Name.Split("-wal")[0].Split("-shm")[0], StringComparer.OrdinalIgnoreCase).Select(g => new KeptData(g.Key, [.. g.Select(KeptFile.Of)])),
            .. root.EnumerateDirectories().Select(d => new KeptData(d.Name, [.. d.EnumerateFiles("*", Everywhere).Select(KeptFile.Of).OrderByDescending(f => f.WrittenUtc)]))
        ];
    }

    private static readonly EnumerationOptions Everywhere = new() { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
}

/// <param name="Path">The whole path.</param>
public sealed record KeptFile(string Name, string Path, long Bytes, DateTimeOffset WrittenUtc)
{
    public static KeptFile Of(FileInfo file) => new(file.Name, file.FullName, file.Length, new DateTimeOffset(file.LastWriteTimeUtc));
}
