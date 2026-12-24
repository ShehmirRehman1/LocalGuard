using System.Runtime.InteropServices;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// The programs that have or had an icon next to the clock of this account. Windows 11 keeps this list for its own settings page.
/// Older versions have no such list, so there it is empty.
/// </summary>
internal static class ClockIcons
{
    private const string Icons = @"Control Panel\NotifyIconSettings";

    public static HashSet<string> ReadPrograms(IRegistryReader registry)
    {
        var programs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var icon in registry.GetSubKeyNames(RegistryArea.User, Icons))
        {
            if (registry.GetValue(RegistryArea.User, $@"{Icons}\{icon}", "ExecutablePath") is string path && Resolve(path) is { } file) programs.Add(file);
        }

        return programs;
    }

    /// <summary>Windows writes well-known folders as a number, such as {6D809377-…} for Program Files.</summary>
    private static string? Resolve(string path)
    {
        if (!path.StartsWith('{')) return Path.IsPathFullyQualified(path) ? path : null;
        var end = path.IndexOf('}', StringComparison.Ordinal);
        if (end < 0 || !Guid.TryParse(path[..(end + 1)], out var folder)) return null;

        var pointer = IntPtr.Zero;
        try
        {
            return SHGetKnownFolderPath(folder, 0, IntPtr.Zero, out pointer) == 0 && Marshal.PtrToStringUni(pointer) is { } root ? Path.Join(root, path[(end + 1)..]) : null;
        }
        finally
        {
            Marshal.FreeCoTaskMem(pointer);
        }
    }

    [DllImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid folder, uint flags, IntPtr token, out IntPtr path);
}
