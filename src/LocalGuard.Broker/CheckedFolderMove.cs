using System.Buffers.Binary;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Broker;

/// <summary>Renames a folder through an open handle, so that a swap for a link in between is noticed.</summary>
internal static class CheckedFolderMove
{
    private const int RenameInfo = 3;

    public static void Move(string from, string to)
    {
        using var handle = FileHandles.OpenForDelete(from);
        if (!FileHandles.PathOf(handle).Equals(from, StringComparison.OrdinalIgnoreCase)) throw new IOException("The folder is really somewhere else, so it was left alone.");

        Rename(handle, to);
        if (FileHandles.PathOf(handle).Equals(to, StringComparison.OrdinalIgnoreCase)) return;
        Rename(handle, from);
        throw new IOException("The new place is a link to somewhere else, so the folder was moved back.");
    }

    // FILE_RENAME_INFO of 64-bit Windows: replace (4) + gap (4), root folder (8), length of the name in bytes (4), name with a closing zero
    private static void Rename(SafeFileHandle handle, string to)
    {
        var name = Encoding.Unicode.GetBytes(to);
        var info = new byte[20 + name.Length + 2];
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(16), name.Length);
        name.CopyTo(info, 20);
        FileHandles.Set(handle, RenameInfo, info, "The folder could not be moved");
    }
}
