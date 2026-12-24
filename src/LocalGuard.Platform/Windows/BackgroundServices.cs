using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>The services that start with Windows and do not belong to it.</summary>
internal static class BackgroundServices
{
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const int StartsByItself = 2;
    private const int IsProgram = 0x30; // other kinds are drivers

    /// <returns>The services of other makers, and how many belong to Windows.</returns>
    public static (List<ServiceSecurityEntry> Others, int FromWindows) Read(IRegistryReader registry, Func<string, (bool? IsSigned, string? Publisher)> verify, string systemFolder)
    {
        var others = new List<ServiceSecurityEntry>();
        var fromWindows = 0;
        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, Services))
        {
            var key = $@"{Services}\{name}";
            if (registry.GetValue(RegistryArea.Machine, key, "Start") is not StartsByItself || registry.GetValue(RegistryArea.Machine, key, "Type") is not int type || (type & IsProgram) == 0) continue;
            if (registry.GetValue(RegistryArea.Machine, key, "ImagePath") is not string command || string.IsNullOrWhiteSpace(command)) continue;

            var program = StartCommand.Program(command, systemFolder);
            var (isSigned, publisher) = StartCommand.Verify(command, systemFolder, verify);
            // The folder alone proves nothing, because an administrator can put any file there
            if (StartupPlaces.IsMicrosoftName(publisher) && (IsInWindows(program, systemFolder) || publisher!.StartsWith("Microsoft Windows", StringComparison.OrdinalIgnoreCase)))
            {
                fromWindows++;
                continue;
            }

            var shown = registry.GetValue(RegistryArea.Machine, key, "DisplayName")?.ToString();
            others.Add(new ServiceSecurityEntry
            {
                ServiceName = name,
                DisplayName = string.IsNullOrWhiteSpace(shown) || shown.StartsWith('@') ? name : shown,
                ImagePath = program,
                StartType = "Auto",
                IsAuthenticodeSigned = isSigned,
                Publisher = publisher
            });
        }

        return (others, fromWindows);
    }

    private static bool IsInWindows(string program, string systemFolder) => program.StartsWith(Path.GetDirectoryName(systemFolder) + @"\", StringComparison.OrdinalIgnoreCase);
}
