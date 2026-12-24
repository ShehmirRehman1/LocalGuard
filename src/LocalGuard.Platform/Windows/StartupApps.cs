using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>The programs that start when somebody signs in, from the places that everyone knows: the Run lists and the Startup folders.</summary>
/// <param name="ownFolder">The Startup folder of this account.</param>
/// <param name="commonFolder">The Startup folder of everyone.</param>
internal sealed class StartupApps(IRegistryReader registry, Func<string, (bool? IsSigned, string? Publisher)> verify, string systemFolder, string ownFolder, string commonFolder, ILocalGuardLogger logger)
{
    private const string Current = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Choices = Current + @"\Explorer\StartupApproved"; // what the user switched on and off in the Task Manager

    public List<StartupEntry> Read() =>
    [
        .. FromList("Registry, for this account", RegistryArea.User, Current + @"\Run", "Run"),
        .. FromList("Registry, for everyone", RegistryArea.Machine, Current + @"\Run", "Run"),
        .. FromList("Registry, for everyone (32-bit)", RegistryArea.Machine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32"),
        .. FromFolder("Startup folder of this account", RegistryArea.User, ownFolder),
        .. FromFolder("Startup folder of everyone", RegistryArea.Machine, commonFolder)
    ];

    /// <summary>An odd first byte means off. An app that nobody ever switched has no entry.</summary>
    private bool IsSwitchedOff(RegistryArea area, string list, string name) => registry.GetValue(area, $@"{Choices}\{list}", name) is byte[] { Length: > 0 } choice && (choice[0] & 1) == 1;

    private IEnumerable<StartupEntry> FromList(string location, RegistryArea area, string path, string choices)
    {
        foreach (var name in registry.GetValueNames(area, path))
        {
            var command = registry.GetValue(area, path, name)?.ToString() ?? string.Empty;
            var (isSigned, publisher) = StartCommand.Verify(command, systemFolder, verify);
            yield return new StartupEntry { Name = name, Command = command, Location = location, IsSwitchedOff = IsSwitchedOff(area, choices, name), IsAuthenticodeSigned = isSigned, Publisher = publisher };
        }
    }

    private List<StartupEntry> FromFolder(string location, RegistryArea area, string folder)
    {
        if (!Directory.Exists(folder)) return [];
        try
        {
            return [.. Directory.EnumerateFiles(folder).Where(f => !Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)).Select(f => FromFile(f, location, area))];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.Warn("WindowsSecurity", $"Could not read the {location}", ex);
            return [];
        }
    }

    private StartupEntry FromFile(string file, string location, RegistryArea area)
    {
        var entry = new StartupEntry { Name = Path.GetFileNameWithoutExtension(file), Command = file, Location = location, IsSwitchedOff = IsSwitchedOff(area, "StartupFolder", Path.GetFileName(file)) };
        if (Path.GetExtension(file).Equals(".exe", StringComparison.OrdinalIgnoreCase))
        {
            entry.ResolvedTargetPath = file;
            (entry.IsAuthenticodeSigned, entry.Publisher) = verify(file);
        }
        else if (OperatingSystem.IsWindows() && WindowsShortcutResolver.ResolveDetails(file) is { } link)
        {
            entry.ResolvedTargetPath = link.TargetPath;
            if (!string.IsNullOrWhiteSpace(link.Arguments)) entry.Command = $"{file} -> {link.TargetPath ?? "?"} {link.Arguments}";
            if (!string.IsNullOrWhiteSpace(link.TargetPath)) (entry.IsAuthenticodeSigned, entry.Publisher) = StartCommand.Verify($"\"{link.TargetPath}\" {link.Arguments}", systemFolder, verify);
        }

        return entry;
    }
}
