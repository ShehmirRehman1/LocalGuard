using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Windows;

namespace LocalGuard.Platform.Uninstall;

internal sealed record UninstallWaits(TimeSpan CheckEvery, TimeSpan ForTheList, TimeSpan ForLastPrograms, TimeSpan ForThePerson)
{
    public static readonly UninstallWaits Normal = new(TimeSpan.FromMilliseconds(700), TimeSpan.FromSeconds(6), TimeSpan.FromSeconds(20), TimeSpan.FromMinutes(30));
}

/// <summary>Runs the uninstaller that came with an app and then checks whether the app is really gone. An exit code alone proves nothing.</summary>
internal sealed class ProgramUninstaller(IRegistryReader registry, Func<IProgramRun> newProcess, UninstallWaits waits, ILocalGuardLogger logger)
{
    public async Task<UninstallResult> RunAsync(RemovableApp app, ProgramCommand command, CancellationToken ct)
    {
        var process = newProcess();
        var start = process.Start(command);
        if (start == StartResult.Cancelled) return new UninstallResult(UninstallOutcome.Cancelled, $"{app.Name} was not uninstalled, because Windows did not get permission.");
        if (start == StartResult.Failed) return new UninstallResult(UninstallOutcome.CouldNotStart, $"The uninstaller of {app.Name} could not be started.");

        // Two clocks: people may take their time, but a feedback page can stay open long after the app is gone
        var open = Stopwatch.StartNew();
        var gone = new Stopwatch();
        while (IsRunning(process) && gone.Elapsed < waits.ForLastPrograms)
        {
            if (!IsInstalled(app)) gone.Start();
            else if (open.Elapsed > waits.ForThePerson) return new UninstallResult(UninstallOutcome.StillRunning, $"The uninstaller of {app.Name} is still open. Finish it, then scan again.");
            await Task.Delay(waits.CheckEvery, ct).ConfigureAwait(false);
        }

        return await IsGoneSoonAsync(app, ct).ConfigureAwait(false)
            ? new UninstallResult(UninstallOutcome.Removed, $"{app.Name} was uninstalled.")
            : new UninstallResult(UninstallOutcome.StillInstalled, $"{app.Name} is still installed. Its uninstaller was closed or did not finish.");
    }

    /// <summary>Windows needs a moment to take an app off its list.</summary>
    public async Task<bool> IsGoneSoonAsync(RemovableApp app, CancellationToken ct)
    {
        var waited = Stopwatch.StartNew();
        while (IsInstalled(app))
        {
            if (waited.Elapsed > waits.ForTheList) return false;
            await Task.Delay(waits.CheckEvery, ct).ConfigureAwait(false);
        }

        return true;
    }

    public bool IsInstalled(RemovableApp app) => InstalledPrograms.Read(registry).Exists(a => a.Key.Equals(app.Key, StringComparison.OrdinalIgnoreCase));

    private bool IsRunning(IProgramRun process)
    {
        try
        {
            return process.IsRunning();
        }
        catch (Exception ex) when (ex is ManagementException or COMException)
        {
            logger.Warn("Uninstall", "Windows did not say which programs are running, so only the list of installed apps is checked", ex);
            return false;
        }
    }
}
