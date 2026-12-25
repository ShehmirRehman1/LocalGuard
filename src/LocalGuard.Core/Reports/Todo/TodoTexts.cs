using LocalGuard.Core.Guide;

namespace LocalGuard.Core.Reports;

/// <summary>What to do about each kind of problem, for people who do not know the technical words.</summary>
internal static class TodoTexts
{
    /// <param name="Title">Empty when the finding's own title is better, because it says how many there are.</param>
    /// <param name="Steps">Clicks outside LocalGuard. Null when LocalGuard has the place for it.</param>
    /// <param name="LastStep">What to do at a place that has no button for it.</param>
    internal sealed record Text(TodoIcon Icon, string Title, string Reason, string[]? Steps = null, string Note = "", string LastStep = "")
    {
        /// <summary>The page of Windows that solves it.</summary>
        public WindowsHelp? InWindows { get; init; }
    }

    private const string InWindowsSecurity = "Click Start, type Windows Security and open it.";
    private const string InWindowsSettings = "Click Start and open Settings.";

    /// <summary>By the id of a security check.</summary>
    private static readonly Dictionary<string, Text> Checks = new(StringComparer.Ordinal)
    {
        ["defender.realtime"] = new(TodoIcon.Shield, "Get the antivirus working", "It is off or out of date",
            [InWindowsSecurity, "Choose Virus & threat protection.", "Click what is marked with a warning, such as Turn on or Update."])
        {
            InWindows = new(WindowsPages.Antivirus, ["Click what is marked with a warning, such as Turn on or Update."])
        },
        ["defender.pua"] = new(TodoIcon.Shield, "Block unwanted apps", "Windows lets annoying apps through"),
        ["defender.tamper"] = new(TodoIcon.Shield, "Protect the antivirus itself", "Other programs could switch it off",
            [InWindowsSecurity, "Choose Virus & threat protection, then Manage settings.", "Turn on Tamper Protection."])
        {
            InWindows = new(WindowsPages.AntivirusSettings, ["Turn on Tamper Protection."])
        },
        ["defender.exclusions"] = new(TodoIcon.Shield, "Check places the antivirus skips", "Malware could hide there",
            [InWindowsSecurity, "Choose Virus & threat protection, then Manage settings.", "At the bottom, click Add or remove exclusions and remove what you do not know."])
        {
            InWindows = new(WindowsPages.AntivirusSettings, ["At the bottom, click Add or remove exclusions and remove what you do not know."])
        },
        ["firewall"] = new(TodoIcon.Door, "Turn on Windows Firewall", "Strangers in a network could get in"),
        ["uac"] = new(TodoIcon.Permission, "Let Windows ask before big changes", "Programs can change Windows without asking",
            ["Click Start, type UAC and open Change User Account Control settings.", "Move the slider to the second mark from the top.", "Click OK."])
        {
            InWindows = new(WindowsPages.AskBeforeChanges, ["Move the slider to the second mark from the top.", "Click OK."])
        },
        ["smartscreen"] = new(TodoIcon.Web, "Let Windows check downloads", "Harmful downloads open without a warning",
            [InWindowsSecurity, "Choose App & browser control, then Reputation-based protection settings.", "Turn on Check apps and files."])
        {
            InWindows = new(WindowsPages.AppControl, ["Open Reputation-based protection settings.", "Turn on Check apps and files."])
        },
        ["secureboot"] = new(TodoIcon.Chip, "Turn on Secure Boot", "Malware could start before Windows",
            ["Save the recovery key of your drive first, if the drive is encrypted.", "Search the maker's help pages for the model of your PC and Secure Boot.", "Follow those steps. The setting is outside Windows."],
            "Ask somebody with experience if you are not sure. A wrong setting there can keep the PC from starting."),
        ["tpm"] = new(TodoIcon.Chip, "Turn on the security chip", "It is there but not in use",
            ["Save the recovery key of your drive first, if the drive is encrypted.", "Search the maker's help pages for the model of your PC and TPM.", "Follow those steps. The setting is outside Windows."],
            "Do not clear the chip, even if a page offers it."),
        ["bitlocker"] = new(TodoIcon.Drive, "Encrypt the drive", "A thief could read your files",
            [InWindowsSettings, "Choose Privacy & security, then Device encryption.", "Turn it on and save the recovery key outside this PC."],
            "Without the recovery key your files can be lost for good. If Device encryption is not there, type BitLocker in the Start menu.")
        {
            InWindows = new(WindowsPages.DeviceEncryption, ["Turn it on and save the recovery key outside this PC."])
        },
        ["hvci"] = new(TodoIcon.Chip, "Turn on Memory Integrity", "Harmful drivers could take over Windows",
            [InWindowsSecurity, "Choose Device security, then Core isolation details.", "Turn on Memory integrity and restart the PC."],
            "If Windows names a driver that is in the way, update that driver first.")
        {
            InWindows = new(WindowsPages.CoreIsolation, ["Turn on Memory integrity and restart the PC."])
        },
        ["lsa.protection"] = new(TodoIcon.Key, "Guard your sign-in secrets", "Harmful programs could read them"),
        ["network.smbv1"] = new(TodoIcon.Network, "Turn off old file sharing", "Ransomware has used it to spread"),
        ["windowsupdate.health"] = new(TodoIcon.Windows, "Get Windows updates going again", "Windows is not getting its fixes",
            [InWindowsSettings, "Choose Windows Update.", "Click Resume updates or Check for updates."])
        {
            InWindows = new(WindowsPages.WindowsUpdate, ["Click Resume updates or Check for updates."])
        },
        ["rdp"] = new(TodoIcon.Devices, "Secure Remote Desktop", "Others could try to sign in from outside",
            [InWindowsSettings, "Choose System, then Remote Desktop.", "Turn it off if you do not use it."],
            "If you use it, open the arrow beside it and turn on Network Level Authentication.")
        {
            InWindows = new(WindowsPages.RemoteDesktop, ["Turn it off if you do not use it."])
        },
        ["exploit.protection"] = new(TodoIcon.Shield, "Put Windows' own protections back", "Some were switched off",
            [InWindowsSecurity, "Choose App & browser control, then Exploit protection settings.", "Set the ones that are off back to On by default."])
        {
            InWindows = new(WindowsPages.ExploitProtection, ["Set the ones that are off back to On by default."])
        },
        ["accounts.builtin"] = new(TodoIcon.Key, "Switch off a built-in account", "Attackers know its name",
            ["Make sure that you can sign in with another administrator account.", "Right-click Start and open Computer Management, then Local Users and Groups, then Users.", "Open the account and tick Account is disabled."],
            "Windows Home does not have this page. Ask somebody with experience there.")
        {
            InWindows = new(WindowsPages.ComputerManagement, ["Make sure that you can sign in with another administrator account.", "Open Local Users and Groups, then Users.", "Open the account and tick Account is disabled."])
        },
        ["signin.automatic"] = new(TodoIcon.Key, "Turn off automatic sign-in", "Any program can read your password",
            ["Press the Windows key and R, type netplwiz and press Enter.", "Tick Users must enter a user name and password, then click OK.", "Change your Windows password."],
            "If the box is missing, open Settings, then Accounts, then Sign-in options, and turn off the setting that allows only Windows Hello.")
        {
            InWindows = new(WindowsPages.SignIn, ["Tick Users must enter a user name and password, then click OK.", "Change your Windows password."])
        }
    };

    /// <summary>By the start of a finding's id. The first match counts.</summary>
    private static readonly (string Kind, Text Text)[] Findings =
    [
        ("security.startup.unusual", new(TodoIcon.Startup, "", "Malware likes these places", Note: "If you do not know one, scan for malware under Security.", LastStep: "Check that you know each program.")),
        ("security.startup.unsigned", new(TodoIcon.Startup, "", "Nobody vouches for some programs", LastStep: "Check that you know each program.")),
        ("security.services.unsigned", new(TodoIcon.Startup, "", "Nobody vouches for some of them", LastStep: "Check that you know each service.")),
        ("security.extensions.outside-store", new(TodoIcon.Puzzle, "", "Some are not from a store", Note: "Remove what you do not know on the Extensions page of the browser.", LastStep: "Check that you know each extension.")),
        ("hardware.disk.critical", new(TodoIcon.Drive, "Back up your files now", "A drive may be failing",
            ["Copy important files to another drive or to the cloud.", "Have the drive replaced."])),
        ("hardware.disk.trend", new(TodoIcon.Drive, "Back up your files", "A drive is getting worse", ["Copy important files to another drive or to the cloud.", "Plan to replace the drive."])),
        ("hardware.disk.wear", new(TodoIcon.Drive, "Keep an eye on a drive", "It is worn or too warm", Note: "For heat, clean the fans and keep the air slots free.", LastStep: "Look at the wear and the temperature.")),
        ("hardware.disk.low-space", new(TodoIcon.Drive, "Free up space", "A drive is nearly full")),
        ("hardware.reliability.unexpected-shutdowns", new(TodoIcon.Power, "Find out why the PC turns off", "It stopped without shutting down", Note: "Often the reason is heat, the power supply or a graphics driver.", LastStep: "Compare the dates with what you did then.")),
        ("hardware.reliability.crashes", new(TodoIcon.Warning, "", "They stopped or no longer answered", LastStep: "Update the program that crashes, or uninstall it and install it again.")),
        ("diagnostics.path.shadowing", new(TodoIcon.Terminal, "", "An old copy may be the one that runs", LastStep: "Uninstall the copy you do not use under Apps.")),
        ("diagnostics.env.", new(TodoIcon.Web, "Check settings that block the internet", "Updates of some tools may fail", Note: "Leave them if you or your company set them on purpose.", LastStep: "See which settings they are.")),
        ("os.pending-reboot", new(TodoIcon.Restart, "Restart the PC", "Updates wait for it", Note: "Save your open work first.")),
        ("os.lifecycle.eol", new(TodoIcon.Windows, "Move to a newer Windows", "This one gets no more fixes",
            ["Back up your important files.", InWindowsSettings, "Choose Windows Update and install the newer version it offers."], "If it offers none, this PC may be too old for it. Ask somebody with experience.")
        {
            InWindows = new(WindowsPages.WindowsUpdate, ["Back up your important files first.", "Install the newer version it offers."])
        }),
        ("os.lifecycle.", new(TodoIcon.Windows, "Plan the move to a newer Windows", "This one soon gets no more fixes",
            ["Back up your important files.", InWindowsSettings, "Choose Windows Update and install the newer version it offers."])
        {
            InWindows = new(WindowsPages.WindowsUpdate, ["Back up your important files first.", "Install the newer version it offers."])
        }),
        ("network.wifi.weaker", new(TodoIcon.Network, "Leave this Wi-Fi, it may be a fake", "Its lock is weaker than before", LastStep: "If you changed the Wi-Fi yourself, click This Is Fine.")),
        ("network.wifi.other-router", new(TodoIcon.Network, "Check whether this Wi-Fi is the right one", "Same name, but another router", LastStep: "If the router is new, click This Is Fine.")),
        ("network.wifi.twin", new(TodoIcon.Network, "Watch out for a copy of this Wi-Fi", "One nearby has the same name and no password", LastStep: "Before you join, check that the Wi-Fi asks for its password.")),
        ("network.wifi.no-lock", new(TodoIcon.Network, "Do nothing private in this Wi-Fi", "It has no password", LastStep: "Use another Wi-Fi or your phone's connection for anything private.")),
        ("network.wifi.old-lock", new(TodoIcon.Network, "Give the Wi-Fi a better lock", "People nearby can break this one", LastStep: "Open the settings of the router and choose WPA3 or WPA2.")),
        ("network.saved-wifi.", new(TodoIcon.Network, "Forget Wi-Fis without a password", "This PC joins them by itself")),
        ("network.lookups.", new(TodoIcon.Web, "Check who finds websites for this PC", "It is not the same as before", LastStep: "If you changed it yourself, click This Is Fine. If not, scan for malware.")),
        ("network.proxy.", new(TodoIcon.Web, "Check a new detour of your web traffic", "Somebody else could read along", LastStep: "If you know it, click This Is Fine. If not, turn it off in Windows.")),
        ("network.guard.", new(TodoIcon.Block, "Update the list of known attackers", "It is more than a month old")),
        ("network.doors.gone", new(TodoIcon.Door, "", "Their programs are gone")),
        ("network.doors.new", new(TodoIcon.Door, "", "Others may reach more programs now", LastStep: "Remove the ones you do not know. For the others, click I Know It.")),
        ("network.router.", new(TodoIcon.Router, "Your router lets the internet in", "The internet can reach a device", LastStep: "Turn it off in the settings of the router, or in the program that opened it.")),
        ("network.devices.", new(TodoIcon.Devices, "", "It was not there before", LastStep: "Click I Know It if it is yours. If not, change the password of your Wi-Fi.")),
        ("decl.recovery.", new(TodoIcon.Restore, "Create a restore point", "There is none to go back to")),
        ("decl.drivers.", new(TodoIcon.Chip, "Look at old device drivers", "Some are more than three years old", LastStep: "See which drivers are old.")),
        ("decl.security.", new(TodoIcon.Network, "Check what listens to your network", "Many programs wait for connections", LastStep: "Check that you know each program."))
    ];

    /// <summary>For findings whose own title says it well enough. The first match counts.</summary>
    private static readonly (string Kind, TodoIcon Icon)[] Icons =
    [
        ("advisory.", TodoIcon.Danger), ("software.overlap.", TodoIcon.Twice), ("reliability.after-update.", TodoIcon.Warning), ("updates.", TodoIcon.Update), ("decl.updates.", TodoIcon.Update),
        ("hardware.disk.", TodoIcon.Drive), ("hardware.battery.", TodoIcon.Health), ("hardware.", TodoIcon.Chip), ("recovery.", TodoIcon.Restore), ("security.hosts.", TodoIcon.Web), ("security.network.", TodoIcon.Network),
        ("diagnostics.process.", TodoIcon.Apps), ("diagnostics.path.", TodoIcon.Path), ("maintenance.cache.", TodoIcon.Trash), ("os.leftover-files", TodoIcon.Trash), ("decl.os.", TodoIcon.Restart), ("os.", TodoIcon.Windows)
    ];

    public static TodoIcon IconFor(string ruleId)
    {
        if (ForFinding(ruleId) is { } text) return text.Icon;
        var known = Array.Find(Icons, i => ruleId.StartsWith(i.Kind, StringComparison.Ordinal));
        return known.Kind is null ? TodoIcon.Shield : known.Icon;
    }

    public static Text? ForCheck(string id) => Checks.GetValueOrDefault(id);

    public static Text? ForFinding(string ruleId) => Array.Find(Findings, f => ruleId.StartsWith(f.Kind, StringComparison.Ordinal)).Text;
}
