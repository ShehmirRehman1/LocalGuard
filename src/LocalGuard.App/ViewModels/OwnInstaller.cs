using System.Diagnostics;
using LocalGuard.Core.Logging;

namespace LocalGuard.App.ViewModels;

/// <summary>
/// Runs LocalGuard's own installer. LocalGuard stays open until the installer has the permission of Windows and says that it is ready,
/// so that a No in that question changes nothing. The names here are also in installer/LocalGuard.iss.
/// </summary>
internal static class OwnInstaller
{
    /// <summary>The installer creates this when it has permission and waits for LocalGuard to close.</summary>
    public const string ReadySignal = "LocalGuard.Setup.Ready";

    /// <summary>Tells the new version that it was opened by its installer.</summary>
    public const string UpdatedArgument = "--updated";

    /// <summary>Only a progress window, no restart of the PC, and LocalGuard opens again afterwards. Problems are still shown.</summary>
    public const string Arguments = "/SILENT /NORESTART /REOPEN=yes";

    private static readonly TimeSpan LookEvery = TimeSpan.FromMilliseconds(200);

    /// <summary>Returns what went wrong, or null when LocalGuard should close now.</summary>
    public static async Task<string?> StartAsync(string file, string folder, string? sha256)
    {
        if (!ShellLauncher.TryValidateVerifiedInstallerPath(file, folder, out var fullPath, out var problem)) return problem;
        try
        {
            // The folder belongs to the user, so the file is checked again. It stays locked until the installer has its permission,
            // because Windows opens it a second time as administrator.
            await using var verified = ShellLauncher.OpenIfHashMatches(fullPath!, sha256);
            if (verified is null) return "The installer changed after it was checked. Download it again.";
            using var installer = Process.Start(new ProcessStartInfo { FileName = fullPath!, Arguments = Arguments, UseShellExecute = true });
            if (installer is null) return "Windows did not start the installer.";
            return await WaitAsync(IsReady, () => installer.HasExited, LookEvery) ? null : "The installer ended before it changed anything. Windows did not get your permission, or the installer had a problem.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            RunContext.Log.Error("AppUpdate", "The installer of LocalGuard could not be started", ex);
            return ex.Message;
        }
    }

    /// <summary>Waits as long as the question of Windows is open. True when the installer is ready.</summary>
    internal static async Task<bool> WaitAsync(Func<bool> isReady, Func<bool> hasEnded, TimeSpan lookEvery)
    {
        while (true)
        {
            var ended = hasEnded();
            if (isReady()) return true;
            if (ended) return false;
            await Task.Delay(lookEvery);
        }
    }

    internal static bool IsReady()
    {
        try
        {
            using var signal = Mutex.OpenExisting(ReadySignal);
            return true;
        }
        catch (WaitHandleCannotBeOpenedException)
        {
            // Quiet: the installer has not said anything yet
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            // Quiet: it is there, but belongs to an administrator
            return true;
        }
    }
}
