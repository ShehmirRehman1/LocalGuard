using System.Text.Json;
using LocalGuard.Core.Logging;

namespace LocalGuard.Core.Uninstall;

/// <summary>
/// Keeps things that were set aside, each in its own folder with a note that says where it came from.
/// Things are renamed and never copied, so nothing is lost halfway and links inside are not followed.
/// </summary>
public sealed class SetAsideStore(string root)
{
    private const string NoteName = "note.json";
    private const string ContentName = "content";
    private static readonly JsonSerializerOptions NoteFormat = new() { WriteIndented = true };

    public string Root { get; } = root;

    /// <summary>Moves a folder or file away and returns its new id. Throws IOException when it stays where it is.</summary>
    public string SetAside(SetAsideInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (!Path.GetPathRoot(info.OriginalPath)!.Equals(Path.GetPathRoot(Path.GetFullPath(Root)), StringComparison.OrdinalIgnoreCase)) throw new IOException("It is on another drive, so it cannot be moved in one step.");
        return SetAside(info, content => Move(info.OriginalPath, content));
    }

    /// <summary>The same for something that is not a file: <paramref name="save"/> gets the place where its content belongs.</summary>
    public string SetAside(SetAsideInfo info, Action<string> save)
    {
        ArgumentNullException.ThrowIfNull(info);
        ArgumentNullException.ThrowIfNull(save);
        var id = Guid.NewGuid().ToString("N");
        var folder = Path.Combine(Root, id);
        Directory.CreateDirectory(folder);
        try
        {
            // The note comes first: a moved folder without one could not be put back
            File.WriteAllText(Path.Combine(folder, NoteName), JsonSerializer.Serialize(info, NoteFormat));
            save(Path.Combine(folder, ContentName));
            return id;
        }
        catch
        {
            if (!Exists(Path.Combine(folder, ContentName))) Directory.Delete(folder, recursive: true);
            throw;
        }
    }

    public IReadOnlyList<(string Id, SetAsideInfo Info)> List()
    {
        var found = new List<(string, SetAsideInfo)>();
        if (!Directory.Exists(Root)) return found;
        foreach (var folder in Directory.EnumerateDirectories(Root))
        {
            var id = Path.GetFileName(folder);
            if (IsId(id) && Read(id) is { } info) found.Add((id, info));
        }

        return [.. found.OrderByDescending(f => f.Item2.SetAsideUtc)];
    }

    public SetAsideInfo? Read(string id)
    {
        if (!IsId(id) || !Exists(ContentOf(id))) return null;
        try
        {
            return JsonSerializer.Deserialize<SetAsideInfo>(File.ReadAllText(Path.Combine(Root, id, NoteName)));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            RunContext.Log.Warn("Uninstall", $"The note of something set aside cannot be read, so it is not listed: {id}", ex);
            return null;
        }
    }

    /// <summary>What was saved for something that is not a file or folder.</summary>
    public string ReadText(string id) => Read(id) is null ? throw new IOException("It is no longer there.") : File.ReadAllText(ContentOf(id));

    /// <summary>Moves a folder or file back. Throws IOException when something is there again.</summary>
    public void PutBack(string id)
    {
        var info = Read(id) ?? throw new IOException("It is no longer there.");
        PutBack(id, content =>
        {
            if (Exists(info.OriginalPath)) throw new IOException("Something with the same name is there again. It was not replaced.");
            Directory.CreateDirectory(Path.GetDirectoryName(info.OriginalPath)!);
            Move(content, info.OriginalPath);
        });
    }

    public void PutBack(string id, Action<string> restore)
    {
        ArgumentNullException.ThrowIfNull(restore);
        if (Read(id) is null) throw new IOException("It is no longer there.");
        restore(ContentOf(id));
        Directory.Delete(Path.Combine(Root, id), recursive: true);
    }

    public void DeleteForGood(string id)
    {
        if (!IsId(id)) throw new IOException("This is not something that was set aside.");
        var folder = new DirectoryInfo(Path.Combine(Root, id));
        if (!folder.Exists) throw new IOException("It is no longer there.");

        DeleteTree(folder);
    }

    // Links are deleted themselves, never what they point to. Windows also refuses to delete read-only files.
    private static void DeleteTree(DirectoryInfo folder)
    {
        foreach (var item in folder.GetFileSystemInfos("*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false }))
        {
            if (item.Attributes.HasFlag(FileAttributes.ReadOnly)) item.Attributes &= ~FileAttributes.ReadOnly;
            if (item is DirectoryInfo inner && !inner.Attributes.HasFlag(FileAttributes.ReparsePoint)) DeleteTree(inner);
            else item.Delete();
        }

        folder.Delete();
    }

    /// <summary>The name of one item: 32 hex digits, so it can never lead anywhere else.</summary>
    public static bool IsId(string? id) => id is { Length: 32 } && Array.TrueForAll(id.ToCharArray(), char.IsAsciiHexDigitLower);

    /// <summary>Size of a file or folder without following links, or null when a part of it cannot be read.</summary>
    public static long? SizeOf(string path)
    {
        try
        {
            if (File.Exists(path)) return new FileInfo(path).Length;
            var all = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
            return new DirectoryInfo(path).EnumerateFiles("*", all).Sum(f => f.Length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Uninstall", "The size of a leftover is unknown", ex);
            return null;
        }
    }

    private string ContentOf(string id) => Path.Combine(Root, id, ContentName);

    private static bool Exists(string path) => File.Exists(path) || Directory.Exists(path);

    private static void Move(string from, string to)
    {
        if (Directory.Exists(from)) Directory.Move(from, to);
        else File.Move(from, to);
    }
}
