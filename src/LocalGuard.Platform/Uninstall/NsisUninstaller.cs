using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Recognizes uninstallers made with NSIS by the name of the tool, which is written in every one of them.</summary>
internal static class NsisUninstaller
{
    private const long LargestUninstaller = 20 * 1024 * 1024;

    public static bool Is(string file)
    {
        try
        {
            return new FileInfo(file).Length <= LargestUninstaller && File.ReadAllBytes(file).AsSpan().IndexOf("Nullsoft"u8) >= 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Uninstall", "An uninstaller could not be read, so it will show its window", ex);
            return false;
        }
    }
}
