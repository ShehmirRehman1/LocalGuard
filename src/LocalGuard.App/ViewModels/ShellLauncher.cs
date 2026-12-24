using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using System.Diagnostics;
using System.Security.Cryptography;
using LocalGuard.Core.Updates;

namespace LocalGuard.App.ViewModels;

/// <summary>
/// Validates and opens strictly scoped HTTPS URLs or local files/folders inside an allowed root directory.
/// </summary>
internal static class ShellLauncher
{
    // Windows can run many more kinds of files than any list of bad ones could name, so this names what LocalGuard itself writes
    private static readonly HashSet<string> ReportEndings = new(StringComparer.OrdinalIgnoreCase) { ".html", ".json", ".txt", ".pdf", ".md", ".csv" };

    internal static bool TryValidateHttpsUrl(string? url, out Uri? uri, out string? error)
    {
        uri = null;
        error = null;

        if (string.IsNullOrWhiteSpace(url))
        {
            error = "No URL provided.";
            return false;
        }

        var trimmed = url.Trim();
        if (ContainsControlChars(trimmed))
        {
            error = "URL contains invalid control characters.";
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var parsed) ||
            !string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            parsed.IsFile ||
            parsed.IsUnc ||
            string.IsNullOrWhiteSpace(parsed.Host))
        {
            error = "Only valid HTTPS URLs are permitted.";
            return false;
        }

        uri = parsed;
        return true;
    }

    internal static bool OpenHttpsUrl(string? url, out string? error)
    {
        if (!TryValidateHttpsUrl(url, out var uri, out error))
        {
            return false;
        }

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = uri!.AbsoluteUri,
                UseShellExecute = true
            });
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("ShellLauncher", "An address could not be opened", ex);
            error = ex.Message;
            return false;
        }
    }

    /// <summary>Opens a page or tool of Windows. LocalGuard gives it no rights: Windows asks by itself where it needs a permission.</summary>
    internal static bool OpenWindows(WindowsPage page, out string? error) => page.IsProgram ? Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, page.Address)) { UseShellExecute = true }, out error) : OpenInExplorer(page.Address, out error);

    internal static bool OpenRecycleBin(out string? error) => OpenInExplorer("shell:RecycleBinFolder", out error);

    /// <summary>Restarts Windows without force, so an app with unsaved work can hold it up. Null when Windows accepted it.</summary>
    internal static string? Restart()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "shutdown.exe"), ["/r", "/t", "0"]) { UseShellExecute = false, CreateNoWindow = true });
            if (proc is null) return "Windows did not start its restart program.";
            return !proc.WaitForExit(5000) || proc.ExitCode == 0 ? null : $"Windows answered with code {proc.ExitCode}.";
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("ShellLauncher", "The PC could not be restarted", ex);
            return ex.Message;
        }
    }

    private static bool OpenInExplorer(string fixedAddress, out string? error) =>
        Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), fixedAddress) { UseShellExecute = false }, out error);

    private static bool Start(ProcessStartInfo fixedStart, out string? error)
    {
        try
        {
            using var proc = Process.Start(fixedStart);
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("ShellLauncher", "A Windows page could not be opened", ex);
            error = ex.Message;
            return false;
        }
    }

    internal static bool TryValidateLocalPath(
        string? path,
        string allowedRootDir,
        bool mustBeDirectory,
        out string? fullPath,
        out string? error)
    {
        fullPath = null;
        error = null;

        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(allowedRootDir))
        {
            error = "Path is missing.";
            return false;
        }

        var trimmedPath = path.Trim();
        if (ContainsControlChars(trimmedPath) || ContainsControlChars(allowedRootDir))
        {
            error = "Path contains invalid control characters.";
            return false;
        }

        string root;
        string candidate;
        try
        {
            root = Path.GetFullPath(allowedRootDir.Trim())
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            candidate = Path.GetFullPath(trimmedPath)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("ShellLauncher", "A folder or file was not opened", ex);
            error = $"Invalid local path: {ex.Message}";
            return false;
        }

        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var isSame = string.Equals(candidate, root, comparison);
        var isChild = candidate.StartsWith(root + Path.DirectorySeparatorChar, comparison);
        if (!isSame && !isChild)
        {
            error = "Path falls outside the allowed LocalGuard directory.";
            return false;
        }

        if (mustBeDirectory)
        {
            if (!Directory.Exists(candidate))
            {
                error = "Target directory does not exist on disk.";
                return false;
            }
        }
        else
        {
            var isFile = File.Exists(candidate);
            var isDir = Directory.Exists(candidate);
            if (!isFile && !isDir)
            {
                error = "Target path does not exist on disk.";
                return false;
            }

            if (isFile)
            {
                var ext = Path.GetExtension(candidate);
                if (!ReportEndings.Contains(ext))
                {
                    error = $"LocalGuard opens only its own reports, not '{Path.GetFileName(candidate)}'.";
                    return false;
                }
            }
        }

        fullPath = candidate;
        return true;
    }

    internal static bool OpenLocalPath(
        string? path,
        string allowedRootDir,
        bool mustBeDirectory,
        out string? error)
    {
        if (!TryValidateLocalPath(path, allowedRootDir, mustBeDirectory, out var fullPath, out error))
        {
            return false;
        }

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = fullPath!,
                UseShellExecute = true
            });
            error = null;
            return true;
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("ShellLauncher", "A folder or file could not be opened", ex);
            error = ex.Message;
            return false;
        }
    }

    internal static bool TryValidateVerifiedInstallerPath(
        string? installerPath,
        string? allowedUpdatesDir,
        out string? fullPath,
        out string? error)
    {
        fullPath = null;
        error = null;

        if (string.IsNullOrWhiteSpace(installerPath) || string.IsNullOrWhiteSpace(allowedUpdatesDir))
        {
            error = "Installer path or updates directory is missing.";
            return false;
        }
        if (ContainsControlChars(installerPath) || ContainsControlChars(allowedUpdatesDir))
        {
            error = "Path contains invalid control characters.";
            return false;
        }

        string candidate;
        string root;
        try
        {
            candidate = Path.GetFullPath(installerPath.Trim());
            root = Path.GetFullPath(allowedUpdatesDir.Trim());
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            RunContext.Log.Error("ShellLauncher", "An installer was not started", ex);
            error = $"Invalid installer path: {ex.Message}";
            return false;
        }

        var rootWithSep = root.EndsWith(Path.DirectorySeparatorChar)
            ? root
            : root + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!candidate.StartsWith(rootWithSep, comparison))
        {
            error = "Refusing to launch installer outside LocalGuard's verified updates directory.";
            return false;
        }

        var fileName = Path.GetFileName(candidate);
        if (!AppUpdateService.IsSafeInstallerFileName(fileName))
        {
            error = $"Refusing to launch unexpected installer filename '{fileName}'.";
            return false;
        }

        if (!Directory.Exists(root) || !File.Exists(candidate))
        {
            error = "Verified installer file does not exist on disk.";
            return false;
        }

        var dirInfo = new DirectoryInfo(root);
        if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint) || dirInfo.LinkTarget is not null)
        {
            error = "Updates directory cannot be a symbolic link or junction.";
            return false;
        }

        var fileInfo = new FileInfo(candidate);
        if (fileInfo.Attributes.HasFlag(FileAttributes.ReparsePoint) || fileInfo.LinkTarget is not null)
        {
            error = "Verified installer file cannot be a symbolic link.";
            return false;
        }

        fullPath = candidate;
        return true;
    }

    internal static FileStream? OpenIfHashMatches(string path, string? expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256)) return null;
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (Convert.ToHexString(SHA256.HashData(stream)).Equals(expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase)) return stream;
        }
        catch (Exception)
        {
            // Quiet: passed on to the caller, which reports it
            stream.Dispose();
            throw;
        }
        stream.Dispose();
        return null;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7f) return true;
        }
        return false;
    }
}
