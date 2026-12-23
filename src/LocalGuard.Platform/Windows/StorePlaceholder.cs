using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Platform.Windows;

/// <summary>Windows has a python.exe that is no Python: it only opens the Microsoft Store or prints an advert.</summary>
internal static class StorePlaceholder
{
    private const uint ShareAll = 0x07;
    private const uint OpenExisting = 3;
    private const uint LinkItself = 0x00200000;
    private const uint ReadLink = 0x000900A8;
    private const int LargestLink = 16 * 1024;

    [SupportedOSPlatform("windows")]
    public static bool Is(string path)
    {
        // Every other program is ruled out without opening it
        if (!Path.GetFileName(path).StartsWith("python", StringComparison.OrdinalIgnoreCase) || new FileInfo(path) is not { Length: 0 }) return false;

        using var handle = CreateFileW(path, 0, ShareAll, 0, OpenExisting, LinkItself, 0);
        var data = new byte[LargestLink];
        if (!handle.IsInvalid && DeviceIoControl(handle, ReadLink, 0, 0, data, data.Length, out var length, 0)) return PointsToStore(data.AsSpan(0, length));
        RunContext.Log.Info("Command", $"Windows did not say what {Path.GetFileName(path)} starts (error {Marshal.GetLastPInvokeError()})");
        return false;
    }

    /// <param name="linkData">What Windows stores for the link, with the package and the program it starts.</param>
    internal static bool PointsToStore(ReadOnlySpan<byte> linkData) => linkData.IndexOf(MemoryMarshal.AsBytes("AppInstallerPythonRedirector".AsSpan())) >= 0;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, nint input, int inputSize, [Out] byte[] output, int outputSize, out int returned, nint overlapped);
}
