using System.Runtime.Versioning;
using System.Security;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using Microsoft.Win32;

namespace LocalGuard.Broker;

/// <summary>Removes old files of Windows itself. Every place is fixed here; a request cannot name one.</summary>
internal static class WindowsCleanup
{
    // Windows' own Disk Cleanup does this work. The number marks the one job LocalGuard gives it.
    private const string CleanupJobs = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches";
    private const string PreviousWindowsJob = "Previous Installations";
    private const string JobMark = "StateFlags7391";
    private static readonly TimeSpan WaitAfterCleanup = TimeSpan.FromMinutes(3);

    public static bool Handles(BrokerActionId action) => action is BrokerActionId.CleanupWindowsTempAndDeliveryOpt or BrokerActionId.RemovePreviousWindows;

    public static async Task<BrokerResult> RunAsync(BrokerActionId action, Action<string>? onLine, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return Result(false, "This is only possible on Windows.", exitCode: 3);
        try
        {
            return action == BrokerActionId.RemovePreviousWindows ? await RemovePreviousWindowsAsync(onLine, ct).ConfigureAwait(false) : await DeleteOldFilesAsync(onLine, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Quiet: the answer says so
            return Result(false, "The cleanup was cancelled. What was already deleted stays deleted.", exitCode: 1223);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            RunContext.Log.Error("WindowsCleanup", $"{action} failed", ex);
            return Result(false, $"The cleanup did not finish: {ex.Message}");
        }
    }

    /// <summary>The complete list of folders in which old files are deleted, and how old they have to be.</summary>
    internal static (string Folder, int Days)[] OldFilePlaces(string windows, string shared) =>
    [
        (Path.Combine(windows, "Temp"), 7),
        (Path.Combine(shared, "Microsoft", "Windows", "WER", "ReportArchive"), 14),
        (Path.Combine(shared, "Microsoft", "Windows", "WER", "ReportQueue"), 14),
        (Path.Combine(windows, "Minidump"), 30),
        (Path.Combine(windows, "LiveKernelReports"), 30),

        // Installers of Windows updates. Windows downloads one again if it still needs it.
        (Path.Combine(windows, "SoftwareDistribution", "Download"), 30)
    ];

    private static async Task<BrokerResult> DeleteOldFilesAsync(Action<string>? onLine, CancellationToken ct)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var shared = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var (removed, skipped) = await Task.Run(() =>
        {
            var done = OldFilePlaces(windows, shared).Select(p => OldFileCleanup.Delete(p.Folder, TimeSpan.FromDays(p.Days), ct))
                .Append(OldFileCleanup.DeleteFile(Path.Combine(windows, "MEMORY.DMP"), TimeSpan.FromDays(30))).ToList();
            return (done.Sum(d => d.Removed), done.Sum(d => d.Skipped));
        }, ct).ConfigureAwait(false);
        var files = $"Old files deleted: {removed}. In use or protected and left alone: {skipped}.";
        onLine?.Invoke(files);

        const string script =
            "if (-not (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue)) { Write-Output 'This Windows has no command to clear shared update downloads.'; exit 0 }; " +
            "try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null; Write-Output 'Shared update downloads cleared.' } " +
            "catch { Write-Output ('Shared update downloads were not cleared: ' + $_.Exception.Message); exit 1 }";
        var powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var result = await AllowlistedProcess.RunAllowlistedProcessAsync(powershell, ["-NoProfile", "-Command", script], BrokerActionId.CleanupWindowsTempAndDeliveryOpt, null, onLine, ct).ConfigureAwait(false);
        result.RedactedOutput = $"{files}\n{result.RedactedOutput}".TrimEnd();
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static async Task<BrokerResult> RemovePreviousWindowsAsync(Action<string>? onLine, CancellationToken ct)
    {
        var folder = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "Windows.old");
        if (!Directory.Exists(folder)) return Result(true, "There is no previous Windows on this PC.");

        using var jobs = Registry.LocalMachine.OpenSubKey(CleanupJobs);
        if (jobs?.GetSubKeyNames().Contains(PreviousWindowsJob, StringComparer.OrdinalIgnoreCase) != true) return Result(false, "Disk Cleanup of this Windows cannot remove a previous Windows, so nothing was done.");

        try
        {
            RemoveMarks(jobs);
            using (var job = Registry.LocalMachine.OpenSubKey($@"{CleanupJobs}\{PreviousWindowsJob}", writable: true)) job!.SetValue(JobMark, 2, RegistryValueKind.DWord);
            var run = await AllowlistedProcess.RunAllowlistedProcessAsync(Path.Combine(Environment.SystemDirectory, "cleanmgr.exe"), ["/sagerun:7391"], BrokerActionId.RemovePreviousWindows, null, onLine, ct).ConfigureAwait(false);
            if (!run.Succeeded) return run;

            // Disk Cleanup may hand the work to a second process, so the folder itself is the proof
            var end = DateTime.UtcNow + WaitAfterCleanup;
            while (Directory.Exists(folder) && DateTime.UtcNow < end) await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            return Directory.Exists(folder)
                ? Result(false, "Disk Cleanup ended, but the previous Windows is still there, at least in part. To remove the rest, open the Settings app of Windows, then System, Storage and Temporary files.")
                : Result(true, "The previous Windows was removed.");
        }
        finally
        {
            RemoveMarks(jobs);
        }
    }

    /// <summary>Without this, a mark left on another job would make Disk Cleanup delete more than was asked for.</summary>
    [SupportedOSPlatform("windows")]
    private static void RemoveMarks(RegistryKey jobs)
    {
        foreach (var name in jobs.GetSubKeyNames())
        {
            using var job = Registry.LocalMachine.OpenSubKey($@"{CleanupJobs}\{name}");
            if (job?.GetValue(JobMark) is null) continue;
            using var writable = Registry.LocalMachine.OpenSubKey($@"{CleanupJobs}\{name}", writable: true);
            writable!.DeleteValue(JobMark, throwOnMissingValue: false);
        }
    }

    private static BrokerResult Result(bool succeeded, string text, int? exitCode = null) =>
        new() { Succeeded = succeeded, ExitCode = exitCode ?? (succeeded ? 0 : 1), Summary = text, RedactedOutput = text };
}
