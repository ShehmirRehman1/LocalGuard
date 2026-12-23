using System.Management;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>Fingerprints the driver files Windows can load, so they can be compared with the security list.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsKernelDrivers
{
    public static List<KernelDriverFile> Read(CheckScope check, ILocalGuardLogger logger, CancellationToken cancellationToken)
    {
        var files = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var file in Directory.EnumerateFiles(Path.Combine(Environment.SystemDirectory, "drivers"), "*.sys")) files[file] = false;

            using var searcher = new ManagementObjectSearcher("SELECT PathName, State FROM Win32_SystemDriver");
            using var results = searcher.Get();
            foreach (ManagementObject driver in results)
            {
                using (driver)
                {
                    if (driver["PathName"]?.ToString() is not { Length: > 0 } path) continue;
                    path = Normalize(path);
                    files[path] = files.GetValueOrDefault(path) || string.Equals(driver["State"]?.ToString(), "Running", StringComparison.OrdinalIgnoreCase);
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or IOException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            logger.Warn("WindowsSecurity", "Could not list every driver", ex);
        }

        var list = new List<KernelDriverFile>();
        var unreadable = 0;
        foreach (var (path, isRunning) in files)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                list.Add(new KernelDriverFile { Path = path, IsRunning = isRunning, ShortHash = AbusedDriver.ShortHash(Convert.ToHexString(SHA256.HashData(stream))) });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logger.Info("WindowsSecurity", $"Driver file not readable: {ex.Message}");
                unreadable++;
            }
        }

        check.Found(list.Count);
        if (unreadable > 0) check.Partly($"{unreadable} of {files.Count} driver files could not be opened.");

        return list;
    }

    internal static string Normalize(string path)
    {
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)) return path[4..];
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) path = path[@"\SystemRoot\".Length..];
        return Path.IsPathRooted(path) ? path : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), path);
    }
}
