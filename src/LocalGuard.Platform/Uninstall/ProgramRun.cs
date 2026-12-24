using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Platform.Uninstall;

internal enum StartResult { Started, Cancelled, Failed }

/// <summary>A running installer or uninstaller with every program it starts.</summary>
internal interface IProgramRun
{
    StartResult Start(ProgramCommand command);

    /// <summary>True while it or a program that it started is running.</summary>
    bool IsRunning();
}

/// <summary>Asks whether a run has ended, and gives an answer also when Windows does not.</summary>
internal sealed class RunWatch(IProgramRun run, ILocalGuardLogger logger)
{
    private const int MostFailures = 5;
    private int _failures;

    /// <summary>One missing answer means "still running", because the next one usually comes. After several, only what is installed can tell.</summary>
    public bool IsRunning()
    {
        try
        {
            var isRunning = run.IsRunning();
            _failures = 0;
            return isRunning;
        }
        catch (Exception ex) when (ex is ManagementException or COMException)
        {
            if (++_failures == 1) logger.Warn("Programs", "Windows did not say which programs are running, so only the list of installed apps is checked", ex);
            return _failures < MostFailures;
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class ProgramRun(ILocalGuardLogger logger) : IProgramRun
{
    private const int CancelledByUser = 1223;
    private readonly HashSet<uint> _family = [];
    private string _startedAfter = string.Empty;

    public static Func<IProgramRun> For(ILocalGuardLogger logger) => () => new ProgramRun(logger);

    /// <summary>Started the way Explorer does it, so Windows itself asks for permission and names the maker. LocalGuard's helper is not involved.</summary>
    public StartResult Start(ProgramCommand command)
    {
        _startedAfter = ManagementDateTimeConverter.ToDmtfDateTime(DateTime.Now.AddSeconds(-1));
        try
        {
            using var process = Process.Start(new ProcessStartInfo(command.Program, command.Arguments) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(command.Program) });
            if (process is null) return StartResult.Failed;
            _family.Add((uint)process.Id);
            return StartResult.Started;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == CancelledByUser)
        {
            // Quiet: the person said no to the Windows permission window, which is reported as the result
            return StartResult.Cancelled;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            logger.Error("Programs", "An installer or uninstaller could not be started", ex);
            return StartResult.Failed;
        }
    }

    // Many installers copy themselves to a temporary folder, start the copy and end. The copy still names its parent.
    public bool IsRunning()
    {
        using var search = new ManagementObjectSearcher($"SELECT ProcessId, ParentProcessId FROM Win32_Process WHERE CreationDate >= '{_startedAfter}'");
        using var results = search.Get();
        var running = new List<(uint Id, uint Parent)>();
        foreach (var item in results.Cast<ManagementObject>())
        {
            using (item) running.Add(((uint)item["ProcessId"], (uint)item["ParentProcessId"]));
        }

        while (running.Exists(p => _family.Contains(p.Parent) && _family.Add(p.Id)))
        {
            // Each round adds one more generation
        }

        return running.Exists(p => _family.Contains(p.Id));
    }
}
