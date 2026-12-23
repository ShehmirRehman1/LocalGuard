namespace LocalGuard.Broker;

/// <summary>Finds programs at fixed places, never through the search path.</summary>
internal static class TrustedProgramLocator
{
    public static string? ResolveTrustedPwsh()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "PowerShell", "7", "pwsh.exe")
        };
        return ResolveFirstExisting(candidates);
    }

    public static string? ResolveTrustedChoco()
    {
        var candidate = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "chocolatey", "bin", "choco.exe");
        return OperatingSystem.IsWindows() && ElevatedProcess.BelongsToAdministrators(candidate) ? candidate : null;
    }

    public static string? ResolveFirstExisting(IEnumerable<string> candidates)
    {
        foreach (var path in candidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                return path;
            }
        }
        return null;
    }

    public static string? ResolveAppExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory;
        var direct = Path.Combine(baseDir, "LocalGuard.App.exe");
        if (File.Exists(direct) && !BrokerProgramHelpers.HasReparsePointInPath(direct))
        {
            return direct;
        }

#if DEBUG
        foreach (var config in new[] { "Release", "Debug" })
        {
            var devSibling = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "LocalGuard.App", "bin", config, "net10.0", "LocalGuard.App.exe"));
            if (File.Exists(devSibling) && !BrokerProgramHelpers.HasReparsePointInPath(devSibling))
            {
                return devSibling;
            }
        }
#endif
        return null;
    }
}
