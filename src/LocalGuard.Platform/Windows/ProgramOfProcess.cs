using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Reads which file a process runs from. The usual way in .NET needs the right to read the memory of the process, which
/// Windows refuses for programs with administrator rights. This question needs less, so it is answered for them too.
/// </summary>
internal static class ProgramOfProcess
{
    private const uint LimitedInformation = 0x1000;
    private const int LongestPath = 32768;

    /// <summary>Null when Windows does not tell, such as for programs of other accounts.</summary>
    public static string? Find(int processId)
    {
        using var process = OpenProcess(LimitedInformation, false, processId);
        if (process.IsInvalid) return null;
        var path = new char[LongestPath];
        var length = path.Length;
        return QueryFullProcessImageName(process, 0, path, ref length) ? new string(path, 0, length) : null;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, [Out] char[] path, ref int length);
}
