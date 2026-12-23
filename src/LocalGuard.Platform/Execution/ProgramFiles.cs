using System.Reflection.PortableExecutable;
using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Execution;

/// <summary>Looks at the program files of an app without running them.</summary>
internal static class ProgramFiles
{
    private const int MostPrograms = 60;
    private static readonly string[] Helpers = ["unins", "update", "setup", "install", "crash", "helper", "report", "service", "elevat", "proxy"];

    /// <summary>Whole program files directly in the app's folder.</summary>
    public static List<string> FindWhole(string folder)
    {
        try
        {
            return Directory.Exists(folder) ? [.. Directory.EnumerateFiles(folder, "*.exe").Take(MostPrograms).Where(f => IsDamaged(f) == false)] : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Updates", "The programs of an app could not be listed", ex);
            return [];
        }
    }

    /// <summary>True when the file is cut off or no program at all, and null when it cannot be read.</summary>
    public static bool? IsDamaged(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var headers = new PEHeaders(file);
            return headers.PEHeader is null || headers.SectionHeaders.Any(s => (long)s.PointerToRawData + s.SizeOfRawData > file.Length);
        }
        catch (BadImageFormatException)
        {
            // Quiet: this is the answer
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            RunContext.Log.Warn("Updates", $"{Path.GetFileName(path)} could not be read", ex);
            return null;
        }
    }

    /// <summary>The one program a person would open, or null when it is not clear.</summary>
    public static string? FindMain(IEnumerable<string> programs) =>
        programs.Where(p => !Array.Exists(Helpers, h => Path.GetFileName(p).Contains(h, StringComparison.OrdinalIgnoreCase))).ToList() is [var only] ? only : null;
}
