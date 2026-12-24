using System.Runtime.InteropServices;
using LocalGuard.Core.Logging;
using LocalGuard.Platform.Execution;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Asks an app without a visible window to quit, with the messages Windows sends when the user signs out. The app can save its
/// work, or refuse. It is never ended by force. The Restart Manager of Windows is not used: it also closes every hidden window,
/// and that left Greenshot running without its icon.
/// </summary>
internal static class PoliteQuit
{
    internal const uint MayYouEnd = 0x11; // WM_QUERYENDSESSION
    internal const uint End = 0x16; // WM_ENDSESSION
    private const nint BecauseOfAnUpdate = 1; // ENDSESSION_CLOSEAPP
    private const uint GiveUpWhenFrozen = 0x2;
    private const uint AnswerTimeoutMs = 5000;

    private delegate bool WindowFound(nint window, nint unused);

    /// <summary>True when every window agreed. The app may need a moment to end after that.</summary>
    public static bool Ask(OpenApp app, ILocalGuardLogger logger)
    {
        var agreed = Ask(WindowsOf(app.ProcessId), Send);
        if (!agreed) logger.Info("Updates", $"{Path.GetFileName(app.ProgramFile)} was not asked to quit, or did not agree");
        return agreed;
    }

    /// <param name="windows">All windows of one program, also the hidden ones. A program without any is left alone.</param>
    /// <param name="send">Sends a message with yes (1) or no (0). Returns the answer, or null when there was none.</param>
    internal static bool Ask(IReadOnlyList<nint> windows, Func<nint, uint, int, nint?> send)
    {
        if (windows.Count == 0) return false;
        var asked = new List<nint>();
        foreach (var window in windows)
        {
            asked.Add(window);
            if (send(window, MayYouEnd, 0) is not (null or 0)) continue;
            foreach (var other in asked) send(other, End, 0); // never mind
            return false;
        }

        foreach (var window in windows) send(window, End, 1);
        return true;
    }

    private static List<nint> WindowsOf(int processId)
    {
        var windows = new List<nint>();
        EnumWindows((window, unused) =>
        {
            _ = GetWindowThreadProcessId(window, out var owner);
            if (owner == processId) windows.Add(window);
            return true;
        }, 0);
        return windows;
    }

    private static nint? Send(nint window, uint message, int yes)
    {
        if (SendMessageTimeout(window, message, yes, BecauseOfAnUpdate, GiveUpWhenFrozen, AnswerTimeoutMs, out var answer) != 0) return answer;

        // Some apps close their windows as soon as the first one is asked
        return IsWindow(window) ? null : 1;
    }

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(WindowFound found, nint unused);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetWindowThreadProcessId(nint window, out int processId);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindow(nint window);

    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SendMessageTimeout(nint window, uint message, nint first, nint second, uint flags, uint timeoutMs, out nint answer);
}
