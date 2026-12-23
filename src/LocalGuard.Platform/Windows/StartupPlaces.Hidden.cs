using LocalGuard.Core.Models;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Places that normal startup lists leave out. The paths come from Microsoft's documentation and MITRE ATT&amp;CK (T1546, T1547, T1137, T1574).
/// Files that Microsoft signed are left out, so what remains was added by somebody.
/// </summary>
public sealed partial class StartupPlaces
{
    private const string Control = @"SYSTEM\CurrentControlSet\Control";
    private const string Current = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Current32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";
    private const string EmptyOnNormalPc = "This place is empty on a normal PC.";
    private const string SeesPassword = "Receives your password while you sign in. Some VPN, fingerprint and company programs add one. Check that you know its maker.";

    private static readonly string[] OfficeApps = ["Word", "Excel", "PowerPoint", "Outlook", "Access", "OneNote", "Visio", "MS Project"];
    private static readonly string[] ScriptEvents = ["Startup", "Shutdown", "Logon", "Logoff"];
    private static readonly string[] LoadedIntoDotNet =
    [
        "DOTNET_STARTUP_HOOKS", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64", "CORECLR_PROFILER_PATH", "CORECLR_PROFILER_PATH_32", "CORECLR_PROFILER_PATH_64"
    ];

    // The programs of the sign-in screen. Attackers replace them to get in without a password.
    private static readonly string[] SignInScreenPrograms = ["sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe", "DisplaySwitch.exe", "AtBroker.exe"];

    private void ReadHiddenPlaces()
    {
        ReadFixedValues();
        ReadPasswordReaders();
        ReadWindowsAddOns();
        ReadExplorerAddOns();
        ReadReplacedParts();
        ReadPolicyScripts();
        ReadOfficeAddIns();
    }

    private void ReadFixedValues()
    {
        const string winlogon = NtVersion + @"\Winlogon";
        AddUnlessNormal(RegistryArea.Machine, @"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters", "AutodialDLL", "rasadhlp.dll", "Network connection helper", "Loaded by programs that open a network connection. Normally this is a file of Windows.");
        AddUnlessNormal(RegistryArea.Machine, Control + @"\BootVerificationProgram", "ImagePath", null, "Runs after Windows started", EmptyOnNormalPc);
        AddUnlessNormal(RegistryArea.Machine, winlogon, "mpnotify", null, "Sign-in program", SeesPassword);
        AddUnlessNormal(RegistryArea.Machine, winlogon, "GinaDLL", null, "Sign-in program", SeesPassword);
        AddUnlessNormal(RegistryArea.Machine, winlogon, "AppSetup", null, "Sign-in program", AtSignIn);
        AddUnlessNormal(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "Debugger", null, "Starts when a program hangs", EmptyOnNormalPc);
        AddUnlessNormal(RegistryArea.Machine, @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs", "ReflectDebugger", null, "Starts when a program hangs", EmptyOnNormalPc);
        AddUnlessNormal(RegistryArea.Machine, Control + @"\Terminal Server\WinStations\RDP-Tcp", "InitialProgram", null, "Starts with Remote Desktop", EmptyOnNormalPc);
        AddParts(Text(RegistryArea.Machine, Control + @"\Terminal Server\Wds\rdpwd", "StartupPrograms"), "Starts with Remote Desktop", "StartupPrograms",
            p => p.Equals("rdpclip", StringComparison.OrdinalIgnoreCase) || p.Equals("rdpclip.exe", StringComparison.OrdinalIgnoreCase), "Normally only the shared clipboard starts here.");

        foreach (var root in new[] { NtVersion, NtVersion32 })
        {
            if (Text(RegistryArea.Machine, root + @"\AeDebug", "Debugger") is { } debugger) AddForeign("Crash helper", debugger, "Starts when a program crashes", "Starts with the rights of whatever program crashes. Developer tools add one.");
        }

        foreach (var name in new[] { "SetupExecute", "PlatformExecute", "Execute", "S0InitialCommand" })
        {
            foreach (var command in Many(RegistryArea.Machine, Session, name)) Add(name, command, "Before Windows starts", $"Runs before Windows and antivirus start. {EmptyOnNormalPc}");
        }

        foreach (var area in Enum.GetValues<RegistryArea>())
        {
            AddUnlessNormal(area, @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "InitialProgram", null, "Starts with Remote Desktop", EmptyOnNormalPc);
            AddUnlessNormal(area, @"Software\Microsoft\Office test\Special\Perf", string.Empty, null, "Loaded into Microsoft Office", $"Every Office app loads this when it starts. {EmptyOnNormalPc}");
            AddUnlessNormal(area, @"Software\Microsoft\HtmlHelp Author", "location", null, "Loaded into help windows", EmptyOnNormalPc);
            foreach (var name in LoadedIntoDotNet)
            {
                AddUnlessNormal(area, area == RegistryArea.User ? "Environment" : Session + @"\Environment", name, null, "Loaded into .NET programs", "Every .NET program loads this. Only developer and monitoring tools set it.");
            }
        }
    }

    private void ReadPasswordReaders()
    {
        foreach (var name in (Text(RegistryArea.Machine, Control + @"\NetworkProvider\Order", "ProviderOrder") ?? string.Empty).Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (Text(RegistryArea.Machine, $@"{Services}\{name}\NetworkProvider", "ProviderPath") is { } dll) AddForeign(name, dll, "Sign-in component", SeesPassword);
        }

        foreach (var kind in new[] { "Credential Providers", "Credential Provider Filters", "PLAP Providers" })
        {
            foreach (var id in registry.GetSubKeyNames(RegistryArea.Machine, $@"{Current}\Authentication\{kind}")) AddPart(id, Text(RegistryArea.Machine, $@"{Current}\Authentication\{kind}\{id}", string.Empty), "Sign-in component", SeesPassword);
        }
    }

    private void ReadWindowsAddOns()
    {
        foreach (var id in registry.GetSubKeyNames(RegistryArea.Machine, @"SOFTWARE\Microsoft\AMSI\Providers")) AddPart(id, null, "Script checker of an antivirus", string.Empty);
        AddEach(@"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders", "DllName", "Clock service", "Loaded by the Windows clock service. Normally only files of Windows are here.");
        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, NtVersion + @"\AppCompatFlags\TelemetryController"))
        {
            // Windows' own entries name a function, not a program
            var command = Text(RegistryArea.Machine, $@"{NtVersion}\AppCompatFlags\TelemetryController\{name}", "Command");
            if (command?.Contains('.', StringComparison.Ordinal) == true) AddForeign(name, command, "Starts with Windows' own diagnostics", "Runs with full rights once a day. Normally only programs of Windows are here.");
        }

        AddEach(NtVersion + @"\Winlogon\GPExtensions", "DllName", "Policy add-on", "Loaded with full rights whenever Windows applies policies. Some company programs add one.");
        AddEach(Control + @"\Print\Providers", "Name", "Printing service", string.Empty);
        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, Control + @"\Print\Environments\Windows x64\Print Processors"))
        {
            var dll = Text(RegistryArea.Machine, $@"{Control}\Print\Environments\Windows x64\Print Processors\{name}", "Driver");
            if (dll is not null) AddForeign(name, dll.Contains('\\', StringComparison.Ordinal) ? dll : $@"{systemFolder}\spool\prtprocs\x64\{dll}", "Printing service", string.Empty);
        }

        foreach (var name in registry.GetValueNames(RegistryArea.Machine, NtVersion + @"\Drivers32"))
        {
            if (Text(RegistryArea.Machine, NtVersion + @"\Drivers32", name) is { } codec) AddForeign(name, codec, "Sound and video add-on", string.Empty);
        }

        foreach (var root in new[] { Current + @"\RunOnceEx", Current32 + @"\RunOnceEx" })
        {
            foreach (var section in registry.GetSubKeyNames(RegistryArea.Machine, root))
            {
                foreach (var name in registry.GetValueNames(RegistryArea.Machine, $@"{root}\{section}").Where(n => n.Length > 0)) AddSingle(RegistryArea.Machine, $@"{root}\{section}", name, "Next sign-in only", string.Empty, name);
            }
        }
    }

    private void ReadExplorerAddOns()
    {
        foreach (var root in new[] { Current, Current32 })
        {
            foreach (var id in registry.GetSubKeyNames(RegistryArea.Machine, $@"{root}\Explorer\Browser Helper Objects")) AddPart(id, null, "Internet Explorer add-on", "Loaded by Internet Explorer and old help windows. Often adware.");
            foreach (var id in registry.GetValueNames(RegistryArea.Machine, $@"{root}\Explorer\ShellExecuteHooks")) AddPart(id, null, "Loaded whenever something is opened", EmptyOnNormalPc);
            foreach (var id in registry.GetValueNames(RegistryArea.Machine, $@"{root}\Explorer\SharedTaskScheduler")) AddPart(id, null, "Loaded into the Windows desktop", EmptyOnNormalPc);
            foreach (var name in registry.GetValueNames(RegistryArea.Machine, $@"{root}\ShellServiceObjectDelayLoad"))
            {
                if (Text(RegistryArea.Machine, $@"{root}\ShellServiceObjectDelayLoad", name) is { } id) AddPart(id, name, "Loaded into the Windows desktop", "Normally only files of Windows are here.");
            }

            foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, $@"{root}\Explorer\ShellIconOverlayIdentifiers"))
            {
                if (Text(RegistryArea.Machine, $@"{root}\Explorer\ShellIconOverlayIdentifiers\{name}", string.Empty) is { } id) AddPart(id, name.Trim(), "Small icons in File Explorer", string.Empty);
            }
        }
    }

    private void ReadReplacedParts()
    {
        foreach (var program in SignInScreenPrograms)
        {
            var path = $@"{systemFolder}\{program}";
            var (isSigned, publisher) = Verify(path);
            if (isSigned == false || (isSigned == true && !IsMicrosoftName(publisher))) Add(program, path, "Sign-in screen", "This is no longer the program that came with Windows. Attackers replace it to get in without a password.");
        }

        // A part of Windows that is registered again for one account is loaded instead of the real one
        const string classes = @"Software\Classes\CLSID";
        foreach (var id in registry.GetSubKeyNames(RegistryArea.User, classes))
        {
            var own = Text(RegistryArea.User, $@"{classes}\{id}\InprocServer32", string.Empty);
            var real = own is null ? null : Text(RegistryArea.Machine, $@"{classes}\{id}\InprocServer32", string.Empty);
            if (real is null || Resolve(real).Equals(Resolve(own!), StringComparison.OrdinalIgnoreCase)) continue;
            // Two files of Windows only load what another setting names, so their own signature proves nothing
            var isLoader = Path.GetFileName(Resolve(own!)).ToUpperInvariant() is "SCROBJ.DLL" or "MSCOREE.DLL";
            if ((IsMicrosoft(own!) && !isLoader) || !IsMicrosoft(real)) continue; // two versions of one other app are no attack on Windows
            Add(Text(RegistryArea.Machine, $@"{classes}\{id}", string.Empty) ?? id, own!, "Replaces a part of Windows", "Loaded instead of a part of Windows, for your account only. Malware uses this to stay hidden.");
        }
    }

    private void ReadPolicyScripts()
    {
        foreach (var area in Enum.GetValues<RegistryArea>())
        {
            foreach (var when in ScriptEvents)
            {
                var root = $@"{Current}\Group Policy\Scripts\{when}";
                foreach (var policy in registry.GetSubKeyNames(area, root))
                {
                    foreach (var number in registry.GetSubKeyNames(area, $@"{root}\{policy}")) AddSingle(area, $@"{root}\{policy}\{number}", "Script", "Policy script", $"Runs at every {when.ToLowerInvariant()}. Normal on work PCs. This place is empty on a home PC.");
                }
            }
        }
    }

    private void ReadOfficeAddIns()
    {
        foreach (var app in OfficeApps)
        {
            foreach (var (area, root) in new[] { (RegistryArea.User, @"Software\Microsoft\Office"), (RegistryArea.Machine, @"SOFTWARE\Microsoft\Office"), (RegistryArea.Machine, @"SOFTWARE\WOW6432Node\Microsoft\Office") })
            {
                foreach (var id in registry.GetSubKeyNames(area, $@"{root}\{app}\Addins"))
                {
                    var key = $@"{root}\{app}\Addins\{id}";
                    if (Number(area, key, "LoadBehavior") is not { } behavior || (behavior & 1) == 0) continue; // switched off
                    var name = Text(area, key, "FriendlyName") ?? id;
                    if (Text(area, key, "Manifest") is { } manifest) Add(name, manifest, $"Starts with {app}", string.Empty);
                    else if (ClassText($@"{id}\CLSID", string.Empty) is { } part) AddPart(part, name, $"Starts with {app}", string.Empty);
                    else Add(name, id, $"Starts with {app}", string.Empty);
                }
            }
        }
    }

    private void AddEach(string root, string valueName, string location, string why)
    {
        foreach (var name in registry.GetSubKeyNames(RegistryArea.Machine, root))
        {
            if (Text(RegistryArea.Machine, $@"{root}\{name}", valueName) is { } file) AddForeign(Text(RegistryArea.Machine, $@"{root}\{name}", string.Empty) ?? name, file, location, why);
        }
    }

    private void AddUnlessNormal(RegistryArea area, string path, string valueName, string? normal, string location, string why)
    {
        if (Text(area, path, valueName) is { } command && !Resolve(command).Equals($@"{systemFolder}\{normal}", StringComparison.OrdinalIgnoreCase)) Add(valueName.Length > 0 ? valueName : location, command, location, why);
    }

    /// <summary>Adds a registered Windows part by its number, unless it is Microsoft's.</summary>
    private void AddPart(string id, string? name, string location, string why)
    {
        var file = ClassText($@"CLSID\{id}\InprocServer32", string.Empty) ?? ClassText($@"WOW6432Node\CLSID\{id}\InprocServer32", string.Empty);
        if (file is not null) AddForeign(name ?? ClassText($@"CLSID\{id}", string.Empty) ?? id, file, location, why);
    }

    /// <summary>Adds a file unless Microsoft signed it. An entry whose file is gone starts nothing, so it is not called unusual.</summary>
    private void AddForeign(string name, string command, string location, string why)
    {
        var (isSigned, publisher) = VerifyCommand(command);
        if (isSigned == true && IsMicrosoftName(publisher)) return;
        Add(name, command, location, isSigned is null && !StartCommand.IsLauncher(Resolve(command)) ? string.Empty : why);
    }

    // Windows itself lets the account's own entry win
    private string? ClassText(string path, string name) => Text(RegistryArea.User, $@"Software\Classes\{path}", name) ?? Text(RegistryArea.Machine, $@"SOFTWARE\Classes\{path}", name);
}
