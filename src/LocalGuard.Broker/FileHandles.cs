using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Broker;

/// <summary>
/// Works on files and folders through open handles. Between a check of a path and its use, a folder that everyone may write to could be
/// swapped for a link to somewhere else. A handle always stays on the thing that was checked.
/// </summary>
internal static class FileHandles
{
    private const uint DeleteAccess = 0x00010000, ReadAttributes = 0x0080, ShareAll = 0x0007, OpenExisting = 3, FolderAndLinkItself = 0x02200000;
    private const int DispositionInfoEx = 21;
    private const byte DeleteNowEvenIfReadOnly = 0x01 | 0x02 | 0x10;

    /// <summary>Opens the file or folder itself, never what a link points to.</summary>
    public static SafeFileHandle OpenForDelete(string path) => Open(path, DeleteAccess | ReadAttributes);

    /// <summary>The long and real form of a path, as Windows itself gives it.</summary>
    public static string RealPath(string path)
    {
        using var handle = Open(path, ReadAttributes);
        return PathOf(handle);
    }

    public static string PathOf(SafeFileHandle handle)
    {
        var text = new char[1024];
        var length = GetFinalPathNameByHandleW(handle, text, text.Length, 0);
        if (length <= 0 || length >= text.Length) throw Problem("Windows did not say where it is");
        var path = new string(text, 0, length);
        return path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    /// <summary>Deletes the open file, or the open folder when it is empty.</summary>
    public static void Delete(SafeFileHandle handle) => Set(handle, DispositionInfoEx, [DeleteNowEvenIfReadOnly, 0, 0, 0], "It could not be deleted");

    public static void Set(SafeFileHandle handle, int kind, byte[] info, string whatFailed)
    {
        if (!SetFileInformationByHandle(handle, kind, info, info.Length)) throw Problem(whatFailed);
    }

    private static SafeFileHandle Open(string path, uint access)
    {
        var handle = CreateFileW(path, access, ShareAll, 0, OpenExisting, FolderAndLinkItself, 0);
        if (!handle.IsInvalid) return handle;
        var problem = Problem("It is in use or cannot be opened");
        handle.Dispose();
        throw problem;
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
