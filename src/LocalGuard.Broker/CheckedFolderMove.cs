using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Broker;

/// <summary>
/// Renames a folder through an open handle. Some programs let everyone write to their maker's folder, so between a check of the path
/// and a normal move that folder could be swapped for a link to a Windows folder. A handle always stays on the folder that was checked.
/// </summary>
internal static class CheckedFolderMove
{
    private const uint DeleteAccess = 0x00010000, ReadAttributes = 0x0080, ShareAll = 0x0007, OpenExisting = 3, FolderAndLinkItself = 0x02200000;
    private const int RenameInfo = 3;

    public static void Move(string from, string to)
    {
        using var handle = CreateFileW(from, DeleteAccess | ReadAttributes, ShareAll, 0, OpenExisting, FolderAndLinkItself, 0);
        if (handle.IsInvalid) throw Problem("The folder is in use or cannot be opened");
        if (!PathOf(handle).Equals(from, StringComparison.OrdinalIgnoreCase)) throw new IOException("The folder is really somewhere else, so it was left alone.");

        Rename(handle, to);
        if (PathOf(handle).Equals(to, StringComparison.OrdinalIgnoreCase)) return;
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
        if (!SetFileInformationByHandle(handle, RenameInfo, info, info.Length)) throw Problem("The folder could not be moved");
    }

    private static string PathOf(SafeFileHandle handle)
    {
        var text = new char[1024];
        var length = GetFinalPathNameByHandleW(handle, text, text.Length, 0);
        if (length <= 0 || length >= text.Length) throw Problem("Windows did not say where the folder is");
        var path = new string(text, 0, length);
        return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    private static IOException Problem(string what)
    {
        var error = Marshal.GetLastPInvokeError();
        return new IOException($"{what}: {new Win32Exception(error).Message} ({error})");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] info, int size);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetFinalPathNameByHandleW(SafeFileHandle handle, [Out] char[] path, int size, uint flags);
}
