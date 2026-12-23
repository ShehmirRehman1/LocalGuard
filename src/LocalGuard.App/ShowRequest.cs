using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace LocalGuard.App;

/// <summary>
/// Lets a second start of LocalGuard bring back the window of the running one, which may be hidden in the tray.
/// Only a signal is passed, no data. It reaches programs of the same Windows session only.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class ShowRequest : IDisposable
{
    public const string Name = "LocalGuard.Gui.Show";
    private const uint AnyProgram = 0xFFFFFFFF;

    private readonly EventWaitHandle _signal;
    private readonly RegisteredWaitHandle _wait;

    private ShowRequest(string name, Action show)
    {
        _signal = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\{name}");
        _wait = ThreadPool.RegisterWaitForSingleObject(_signal, (_, _) => show(), null, Timeout.Infinite, executeOnlyOnce: false);
    }

    /// <summary><paramref name="show"/> is called on a background thread.</summary>
    public static ShowRequest Listen(string name, Action show) => new(name, show);

    /// <summary>Returns false when no running program listens.</summary>
    public static bool Send(string name)
    {
        if (!EventWaitHandle.TryOpenExisting($@"Local\{name}", out var signal)) return false;
        using (signal)
        {
            // Windows lets only the program the person just started come to the front, so it passes that right on
            AllowSetForegroundWindow(AnyProgram);
            return signal.Set();
        }
    }

    public void Dispose()
    {
        _wait.Unregister(null);
        _signal.Dispose();
    }

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AllowSetForegroundWindow(uint processId);
}
