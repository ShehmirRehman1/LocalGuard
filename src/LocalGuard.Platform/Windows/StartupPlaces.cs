using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Reads the less known places from which programs start with Windows. Those that are empty on a normal PC,
/// or hold one fixed value, are marked unusual because malware likes them.
/// </summary>
public sealed partial class StartupPlaces(IRegistryReader registry, Func<string, (bool? IsSigned, string? Publisher)> verify, string systemFolder)
{
    private const string NtVersion = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const string NtVersion32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion";
    private const string Session = @"SYSTEM\CurrentControlSet\Control\Session Manager";
    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string AtSignIn = "Runs when you sign in. This place is empty on a normal PC.";

    private static readonly HashSet<string> NormalSignInParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", "negoexts", "wlidssp", "scecli", "rassfm", "\"\""
    };

    private static readonly string[] HijackableTypes = ["exefile", "batfile", "cmdfile", "mscfile", "ms-settings", "Folder"];

    private static readonly (string Browser, string Path)[] ForcedExtensions =
    [
        ("Chrome", @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"),
        ("Edge", @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"),
        ("Brave", @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist")
    ];

    private readonly List<StartupEntry> _entries = [];
    private readonly Dictionary<string, (bool? IsSigned, string? Publisher)> _verified = new(StringComparer.OrdinalIgnoreCase);

    public List<StartupEntry> Read()
    {
        _entries.Clear();
        ReadSignIn();
        ReadInjectedParts();
        ReadHijackedPrograms();
        ReadForcedExtensions();
        ReadOrdinaryPlaces();
        ReadHiddenPlaces();
        return [.. _entries.DistinctBy(e => (e.Location, e.Name, e.Command))];
    }

    private void ReadSignIn()
    {
        const string winlogon = NtVersion + @"\Winlogon";
        foreach (var area in Enum.GetValues<RegistryArea>())
        {
            AddParts(Text(area, winlogon, "Shell"), "Windows shell", "Shell",
                p => p.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase), "Starts next to, or instead of, the Windows desktop.");
            AddSingle(area, winlogon, "Taskman", "Windows shell", "Replaces a Windows program at sign-in. This place is empty on a normal PC.");
            foreach (var name in registry.GetValueNames(area, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"))
            {
                AddSingle(area, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", name, "Startup policy", AtSignIn);
            }
        }

        AddParts(Text(RegistryArea.Machine, winlogon, "Userinit"), "Sign-in program", "Userinit",
            p => p.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase) || p.EndsWith(@"\system32\userinit.exe", StringComparison.OrdinalIgnoreCase),
            "Starts before the desktop, next to the normal Windows sign-in program.");
        AddSingle(RegistryArea.User, "Environment", "UserInitMprLogonScript", "Sign-in script", AtSignIn);
        AddSingle(RegistryArea.User, NtVersion + @"\Windows", "Load", "Old startup value", AtSignIn);
        AddSingle(RegistryArea.User, NtVersion + @"\Windows", "Run", "Old startup value", AtSignIn);
    }

    private void ReadInjectedParts()
    {
        foreach (var root in new[] { NtVersion, NtVersion32 })
        {
            if (Number(RegistryArea.Machine, root + @"\Windows", "LoadAppInit_DLLs") == 1)
            {
                AddSingle(RegistryArea.Machine, root + @"\Windows", "AppInit_DLLs", "Loaded into every program", "Windows loads this into every program with a window. This place is empty on a normal PC.");
            }
        }

        foreach (var name in registry.GetValueNames(RegistryArea.Machine, Session + @"\AppCertDlls"))
        {
            AddSingle(RegistryArea.Machine, Session + @"\AppCertDlls", name, "Loaded into every program", "Windows loads this whenever a program starts another one. This place is empty on a normal PC.");
        }

        foreach (var command in Many(RegistryArea.Machine, Session, "BootExecute").Where(c => !c.StartsWith("autocheck autochk", StringComparison.OrdinalIgnoreCase)))
        {
            Add("BootExecute", command, "Before Windows starts", "Runs before Windows and antivirus start. Normally only the disk check is here.");
        }

        foreach (var name in new[] { "Authentication Packages", "Security Packages", "Notification Packages" })
        {
            foreach (var package in Many(RegistryArea.Machine, Lsa, name).Where(p => !NormalSignInParts.Contains(p)))
            {
                Add(package, package, "Sign-in component", "Can see passwords while you sign in. Some company sign-in products and VPNs add one.");
            }
        }

        foreach (var name in registry.GetValueNames(RegistryArea.Machine, @"SOFTWARE\Microsoft\NetSh"))
        {
            var dll = Text(RegistryArea.Machine, @"SOFTWARE\Microsoft\NetSh", name);
            if (dll is not null && !IsMicrosoft(dll)) Add(dll, dll, "Network tool add-on", "Loaded by a Windows network tool. Normally only Microsoft files are here. Some VPN apps add one.");
        }
    }

    private void ReadHijackedPrograms()
    {
        const string options = NtVersion + @"\Image File Execution Options";
        foreach (var program in registry.GetSubKeyNames(RegistryArea.Machine, options))
        {
            AddSingle(RegistryArea.Machine, $@"{options}\{program}", "Debugger", "Replaces another program", $"Starts instead of {program}. Some system tools do this on purpose.", program);
        }

        const string exits = NtVersion + @"\SilentProcessExit";
        foreach (var program in registry.GetSubKeyNames(RegistryArea.Machine, exits))
        {
            AddSingle(RegistryArea.Machine, $@"{exits}\{program}", "MonitorProcess", "Starts when another program closes", $"Starts whenever {program} closes. This place is empty on a normal PC.", program);
        }

        foreach (var area in Enum.GetValues<RegistryArea>())
        {
            AddSingle(area, @"Software\Microsoft\Command Processor", "AutoRun", "Every command window", "Runs each time a command window opens. Some developer tools add this.");
        }

        foreach (var type in HijackableTypes)
        {
            AddSingle(RegistryArea.User, $@"Software\Classes\{type}\shell\open\command", string.Empty, "Replaces how Windows opens files", $"Changes what happens when Windows opens a \"{type}\" item, for your account only. Malware uses this to get administrator rights.", type);
        }

        if (Text(RegistryArea.User, @"Control Panel\Desktop", "SCRNSAVE.EXE") is { } saver &&
            !Environment.ExpandEnvironmentVariables(saver).StartsWith(systemFolder, StringComparison.OrdinalIgnoreCase) && saver.Contains('\\', StringComparison.Ordinal))
        {
            Add("Screen saver", saver, "Screen saver", "This screen saver is not one that came with Windows. Screen savers are ordinary programs.");
        }
    }

    private void ReadForcedExtensions()
    {
        foreach (var (browser, path) in ForcedExtensions)
        {
            foreach (var area in Enum.GetValues<RegistryArea>())
            {
                foreach (var id in registry.GetValueNames(area, path).Select(name => Text(area, path, name)).OfType<string>().Select(v => v.Split(';')[0].Trim()))
                {
                    Add($"{browser} extension", id, "Forced browser extension", $"A policy forces this extension into {browser}, and you cannot remove it there. Normal on work PCs. On a home PC it is often adware.");
                }
            }
        }
    }

    private void ReadOrdinaryPlaces()
    {
        foreach (var (area, path) in new[]
        {
            (RegistryArea.User, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            (RegistryArea.Machine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce")
        })
        {
            foreach (var name in registry.GetValueNames(area, path)) AddSingle(area, path, name, "Next sign-in only", string.Empty, name);
        }

        foreach (var root in new[] { @"SOFTWARE\Microsoft\Active Setup\Installed Components", @"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components" })
        {
            foreach (var id in registry.GetSubKeyNames(RegistryArea.Machine, root))
            {
                var command = Text(RegistryArea.Machine, $@"{root}\{id}", "StubPath");
                if (command is null || !command.Contains('\\', StringComparison.Ordinal) || IsMicrosoft(command)) continue;
                Add(Text(RegistryArea.Machine, $@"{root}\{id}", string.Empty) ?? id, command, "First sign-in of each user", string.Empty);
            }
        }

        const string monitors = @"SYSTEM\CurrentControlSet\Control\Print\Monitors";
        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, monitors))
        {
            var dll = Text(RegistryArea.Machine, $@"{monitors}\{name}", "Driver");
            if (dll is not null && !IsMicrosoft(dll)) Add(name, dll, "Printing service", string.Empty);
        }

        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, Services))
        {
            if (Text(RegistryArea.Machine, $@"{Services}\{name}", "ImagePath")?.Contains("svchost.exe", StringComparison.OrdinalIgnoreCase) != true) continue;
            var dll = Text(RegistryArea.Machine, $@"{Services}\{name}\Parameters", "ServiceDll");
            if (dll is not null && !Resolve(dll).StartsWith(systemFolder, StringComparison.OrdinalIgnoreCase) && !IsMicrosoft(dll)) Add(name, dll, "Shared Windows service", string.Empty);
        }
    }

    private void AddParts(string? value, string location, string name, Func<string, bool> isNormal, string why)
    {
        foreach (var part in (value ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Where(p => !isNormal(p)))
        {
            Add(name, part, location, why);
        }
    }

    private void AddSingle(RegistryArea area, string path, string valueName, string location, string why, string? displayName = null)
    {
        if (Text(area, path, valueName) is { } command) Add(displayName ?? valueName, command, location, why);
    }

    private void Add(string name, string command, string location, string why)
    {
        var (isSigned, publisher) = Verify(Resolve(command));
        _entries.Add(new StartupEntry
        {
            Name = name, Command = command, Location = location, IsAuthenticodeSigned = isSigned, Publisher = publisher,
            IsUnusual = why.Length > 0, WhyUnusual = why
        });
    }

    private bool IsMicrosoft(string command) => Verify(Resolve(command)) is (true, var publisher) && IsMicrosoftName(publisher);

    // Microsoft's hardware lab signs files of other makers too
    private static bool IsMicrosoftName(string? publisher) =>
        publisher?.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase) == true && !publisher.Contains("Hardware Compatibility", StringComparison.OrdinalIgnoreCase);

    private (bool? IsSigned, string? Publisher) Verify(string path)
    {
        if (!_verified.TryGetValue(path, out var known)) _verified[path] = known = verify(path);
        return known;
    }

    /// <summary>Finds the program file in a command line. A bare file name means the Windows system folder.</summary>
    private string Resolve(string command)
    {
        var text = Environment.ExpandEnvironmentVariables(command.Trim());
        if (text.StartsWith('"') && text.IndexOf('"', 1) is > 1 and var quote)
        {
            text = text[1..quote];
        }
        else
        {
            foreach (var ending in new[] { ".exe", ".dll", ".scr", ".bat", ".cmd" })
            {
                if (text.IndexOf(ending, StringComparison.OrdinalIgnoreCase) is > 0 and var at)
                {
                    text = text[..(at + ending.Length)];
                    break;
                }
            }
        }

        return text.Contains('\\', StringComparison.Ordinal) ? text : $@"{systemFolder}\{text}";
    }

    private string? Text(RegistryArea area, string path, string name) =>
        registry.GetValue(area, path, name) is string text && !string.IsNullOrWhiteSpace(text) ? text.Trim() : null;

    private int? Number(RegistryArea area, string path, string name) => registry.GetValue(area, path, name) as int?;

    private IEnumerable<string> Many(RegistryArea area, string path, string name) =>
        registry.GetValue(area, path, name) is string[] values ? values.Select(v => v.Trim()).Where(v => v.Length > 0) : [];
}
