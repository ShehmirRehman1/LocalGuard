using LocalGuard.Core.Identity;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Core.Security;

/// <summary>
/// Which folders the administrator helper may set aside: only a program's own folder in Program Files that no installed app uses.
/// The helper checks this itself and does not rely on the app that asked.
/// </summary>
public static class ProgramFolderRules
{
    public const string SetAsideFolderName = "LocalGuard Removed";
    private const int LongestPath = 240;

    /// <summary>Returns why the folder may not be moved, or null when it may.</summary>
    public static string? FindProblem(string? path, IReadOnlyList<string> programFolders, IEnumerable<string> usedPaths)
    {
        ArgumentNullException.ThrowIfNull(programFolders);
        ArgumentNullException.ThrowIfNull(usedPaths);
        if (string.IsNullOrWhiteSpace(path) || path.Length > LongestPath || !Path.IsPathFullyQualified(path)) return "The folder is not a full path.";
        if (path.IndexOfAny(['*', '?', '"', '<', '>', '|', '/']) >= 0 || path.IndexOf(':', 2) >= 0 || Array.Exists(path.ToCharArray(), char.IsControl)) return "The folder name has characters that are not allowed.";
        if (Path.GetFullPath(path) != path || path.EndsWith(Path.DirectorySeparatorChar)) return "The folder is not written in its plain form.";

        var root = programFolders.FirstOrDefault(p => p.Length > 0 && InstallFolders.IsInside(path, p));
        if (root is null) return "The folder is not in Program Files.";
        var parts = path[(root.Length + 1)..].Split(Path.DirectorySeparatorChar);
        if (parts.Length > 2) return "The folder is too deep to be a program's own folder.";
        if (Array.Exists(parts, LeftoverNames.IsProtected)) return "The folder belongs to Windows or to several programs.";
        return usedPaths.Any(used => used.Equals(path, StringComparison.OrdinalIgnoreCase) || InstallFolders.IsInside(used, path) || InstallFolders.IsInside(path, used))
            ? "An installed program or a Windows service still uses the folder."
            : null;
    }

    /// <summary>The path at the start of a registry text such as <c>"C:\Acme\un.exe" /x</c> or <c>\??\C:\Acme\a.sys</c>, or null when there is none.</summary>
    public static string? PathIn(string? text)
    {
        var value = Environment.ExpandEnvironmentVariables(text ?? string.Empty).Trim();
        if (value.StartsWith(@"\??\", StringComparison.Ordinal)) value = value[4..];
        if (value.StartsWith('"')) value = value.IndexOf('"', 1) is > 1 and var end ? value[1..end] : value[1..];
        else if (value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase) is >= 0 and var exe) value = value[..(exe + 4)];
        return InstallFolders.Clean(value);
    }
}
