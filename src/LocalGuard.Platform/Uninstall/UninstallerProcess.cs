using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Platform.Uninstall;

internal enum StartResult { Started, Cancelled, Failed }

/// <summary>A running uninstaller with every program it starts.</summary>
internal interface IUninstallerProcess
{
    StartResult Start(UninstallCommand command);

    /// <summary>True while the uninstaller or a program that it started is running.</summary>
    bool IsRunning();
}

[SupportedOSPlatform("windows")]
internal sealed class UninstallerProcess(ILocalGuardLogger logger) : IUninstallerProcess
{
    private const int CancelledByUser = 1223;
    private readonly HashSet<uint> _family = [];
    private string _startedAfter = string.Empty;

    public static Func<IUninstallerProcess> For(ILocalGuardLogger logger) => () => new UninstallerProcess(logger);

    /// <summary>Started the way Explorer does it, so Windows itself asks for permission and names the maker. LocalGuard's helper is not involved.</summary>
    public StartResult Start(UninstallCommand command)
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
            logger.Error("Uninstall", "The app's own uninstaller could not be started", ex);
            return StartResult.Failed;
        }
    }

    // Many uninstallers copy themselves to a temporary folder, start the copy and end. The copy still names its parent.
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
