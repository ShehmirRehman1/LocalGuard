using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace LocalGuard.Platform.Universal;

/// <summary>The search path of the signed-in account.</summary>
public interface IUserPathStore
{
    (string Value, RegistryValueKind Kind) Read();
    void Write(string value, RegistryValueKind kind);
}

/// <summary>Reads and writes the real one in the Windows registry. Nothing else in the registry is touched.</summary>
public sealed class RegistryUserPathStore : IUserPathStore
{
    private const string KeyName = "Environment";
    private const string ValueName = "Path";

    public (string Value, RegistryValueKind Kind) Read()
    {
        if (!OperatingSystem.IsWindows()) return (string.Empty, default);
        using var key = Registry.CurrentUser.OpenSubKey(KeyName);
        var value = key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
        return value is null ? (string.Empty, RegistryValueKind.String) : (value, key!.GetValueKind(ValueName));
    }

    public void Write(string value, RegistryValueKind kind)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var key = Registry.CurrentUser.OpenSubKey(KeyName, writable: true) ?? throw new IOException("Windows does not let this account change its search path.");
        key.SetValue(ValueName, value, kind);
        // Tells open programs, such as Explorer, to read it again
        _ = SendMessageTimeoutW(0xffff, 0x001A, IntPtr.Zero, KeyName, 0x0002, 1000, out _);
    }

    [SupportedOSPlatform("windows")]
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message, IntPtr wParam, string lParam, uint flags, uint timeout, out IntPtr result);
}
