using System.ComponentModel;
using System.Diagnostics;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Execution;

/// <summary>One running program of an installed app.</summary>
public sealed record OpenApp(string ProgramFile, int ProcessId, DateTimeOffset StartedUtc, bool HasWindow);

public enum OpenOutcome
{
    Opened,

    /// <summary>It did not open, for example because it moved. That does not mean it is broken.</summary>
    Failed,

    /// <summary>Windows says the file is no working program.</summary>
    Broken
}

public interface IOpenApps
{
    /// <summary>Programs that run from this folder. Programs of other accounts or with more rights are not visible, so they are missing.</summary>
    IReadOnlyList<OpenApp> Find(string folder);

    /// <summary>Asks the windows to close, like pressing X. Returns false when something is still running afterwards. Never ends a program by force.</summary>
    Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct);

    OpenOutcome Reopen(OpenApp app);
}

public sealed class OpenApps(ILocalGuardLogger logger) : IOpenApps
{
    // Long enough to answer "Do you want to save?"
    private static readonly TimeSpan CloseWait = TimeSpan.FromSeconds(45);
    // Windows error numbers for "not a valid program" and "its side-by-side parts are wrong"
    private const int NotAProgram = 193;
    private const int PartsMissing = 14001;
    private static readonly TimeSpan CheckAgainAfter = TimeSpan.FromMilliseconds(300);

    public IReadOnlyList<OpenApp> Find(string folder)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        var found = new List<OpenApp>();
        if (!OperatingSystem.IsWindows()) return found;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.Id != Environment.ProcessId && process.Id > 4 && process.MainModule?.FileName is { } file && InstallFolders.IsInside(file, folder))
                    {
                        found.Add(new OpenApp(file, process.Id, StartOf(process), process.MainWindowHandle != 0));
                    }
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
                {
                    // Quiet: Windows hides programs of other accounts and of administrators, and some end while they are looked at
                }
            }
        }

        return found;
    }

    public async Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var asked = new HashSet<nint>();
        var waited = Stopwatch.StartNew();
        while (true)
        {
            var isAnyLeft = false;
            foreach (var app in apps)
            {
                using var process = TryGet(app);
                if (process is null) continue;
                isAnyLeft = true;

                // Each window is asked once, so a question about unsaved work is not pushed away
                AskOnce(asked, process.MainWindowHandle, process.CloseMainWindow);
            }

            if (!isAnyLeft) return true;
            if (waited.Elapsed > CloseWait) return false;
            await Task.Delay(CheckAgainAfter, ct).ConfigureAwait(false);
        }
    }

    /// <summary>A window counts as asked only when Windows passed the request on. It does not while the window has a question open.</summary>
    internal static void AskOnce(HashSet<nint> asked, nint window, Func<bool> close)
    {
        if (window != 0 && !asked.Contains(window) && close()) asked.Add(window);
    }

    public OpenOutcome Reopen(OpenApp app)
    {
        ArgumentNullException.ThrowIfNull(app);
        try
        {
            using var started = Process.Start(new ProcessStartInfo(app.ProgramFile) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(app.ProgramFile) });
            return started is null ? OpenOutcome.Failed : OpenOutcome.Opened;
        }
        catch (Exception ex) when (ex is Win32Exception or IOException)
        {
            logger.Warn("Updates", $"{Path.GetFileName(app.ProgramFile)} could not be opened", ex);
            return ex is Win32Exception { NativeErrorCode: NotAProgram or PartsMissing } ? OpenOutcome.Broken : OpenOutcome.Failed;
        }
    }

    private static DateTimeOffset StartOf(Process process) => new(process.StartTime.ToUniversalTime());

    /// <summary>The same program that was found before, or null when it has ended. Windows gives old numbers to new programs.</summary>
    private static Process? TryGet(OpenApp app)
    {
        Process? process = null;
        try
        {
            process = Process.GetProcessById(app.ProcessId);
            if (!process.HasExited && StartOf(process) == app.StartedUtc) return process;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            // Quiet: the program has ended, which is what was asked for
        }

        process?.Dispose();
        return null;
    }
}
