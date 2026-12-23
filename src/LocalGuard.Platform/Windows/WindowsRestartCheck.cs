using System.Runtime.Versioning;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Tells apart two things that are often mixed up: Windows asking for a restart to finish its own updates, and other programs
/// leaving files to be replaced at the next start, which can wait.
/// </summary>
internal static class WindowsRestartCheck
{
    [SupportedOSPlatform("windows")]
    public static void Read(OsInfo os, CheckScope check)
    {
        using var servicing = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        using var update = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        using var session = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
        Apply(os, servicing is not null, update is not null, session?.GetValue("PendingFileRenameOperations") as string[]);
        check.Found(os.PendingRebootReasons.Count + os.LeftoverFileOperations.Count);
    }

    internal static void Apply(OsInfo os, bool isServicingWaiting, bool isUpdateWaiting, string[]? fileOperations)
    {
        if (isServicingWaiting) os.PendingRebootReasons.Add("Windows is waiting to finish installing or removing one of its parts.");
        if (isUpdateWaiting) os.PendingRebootReasons.Add("Windows Update is waiting to finish an update.");
        os.PendingReboot = os.PendingRebootReasons.Count > 0;
        os.LeftoverFileOperations = ReadLeftovers(fileOperations);
    }

    /// <summary>The value is a list of pairs: the file, then its new place. An empty new place means "delete".</summary>
    internal static List<string> ReadLeftovers(string[]? operations)
    {
        var files = new List<string>();
        for (var i = 0; i < (operations?.Length ?? 0); i += 2)
        {
            var source = Clean(operations![i]);
            var target = i + 1 < operations.Length ? Clean(operations[i + 1]) : string.Empty;
            if (source.Length == 0 && target.Length == 0) continue;
            if (IsTemporary(source) && (target.Length == 0 || IsTemporary(target))) continue;
            files.Add(target.Length == 0 ? $"Delete {source}" : $"Replace {target}");
        }

        return files;
    }

    private static string Clean(string? path)
    {
        var text = path?.Trim().TrimStart('!') ?? string.Empty;
        return text.StartsWith(@"\??\", StringComparison.Ordinal) ? text[4..] : text;
    }

#pragma warning disable S5443 // Only compares text, nothing is written there
    private static bool IsTemporary(string path) =>
        path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
        path.Contains(@"\edge_BITS_", StringComparison.OrdinalIgnoreCase) ||
        path.Contains(@"\scoped_dir", StringComparison.OrdinalIgnoreCase);
#pragma warning restore S5443
}
