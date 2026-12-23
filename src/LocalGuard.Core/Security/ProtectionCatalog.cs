using System.Globalization;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Security;

/// <summary>One Windows protection LocalGuard can switch on and put back exactly as it was.</summary>
public sealed record ProtectionSetting
{
    public required string Id { get; init; }
    public required string Title { get; init; }

    /// <summary>Registry key below HKEY_LOCAL_MACHINE, or empty for a Microsoft Defender preference.</summary>
    public string KeyPath { get; init; } = string.Empty;
    public required string ValueName { get; init; }
    public required int OnValue { get; init; }

    /// <summary>Every value from this one up counts as switched on; null means only <see cref="OnValue"/> does.</summary>
    public int? OnFrom { get; init; }

    /// <summary>Highest value Windows understands. Anything else is never written.</summary>
    public required int MaxValue { get; init; }

    /// <summary>What a missing value means.</summary>
    public required bool IsOnWhenNotSet { get; init; }

    /// <summary>The weakness only exists when the same value is also set for the signed-in user.</summary>
    public bool WeakOnlyWithUserValue { get; init; }

    /// <summary>True for an optional protection Windows leaves off; false for a safe default that something switched off.</summary>
    public bool IsExtra { get; init; }
    public HealthStatus StatusWhenOff { get; init; } = HealthStatus.AttentionRequired;
    public required string OnText { get; init; }
    public required string OffText { get; init; }
    public required string WhatChanges { get; init; }
    public required string MayBreak { get; init; }

    public bool IsDefenderPreference => KeyPath.Length == 0;
    public IEnumerable<int> KnownValues => Enumerable.Range(0, MaxValue + 1);
    public bool IsOn(int? value) => value is { } v ? v == OnValue || v >= OnFrom : IsOnWhenNotSet;
}

/// <summary>
/// The complete list of protections LocalGuard may change. The elevated helper reads this same list, so it can never be
/// asked to write any other setting or value.
/// </summary>
public static class ProtectionCatalog
{
    /// <summary>Stands for "the value did not exist", which is different from zero.</summary>
    public const string NotSet = "not-set";

    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";

    public static IReadOnlyList<ProtectionSetting> All { get; } =
    [
        new()
        {
            Id = "driver-blocklist", Title = "Blocking of Dangerous Drivers",
            KeyPath = @"SYSTEM\CurrentControlSet\Control\CI\Config", ValueName = "VulnerableDriverBlocklistEnable",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Microsoft's list of dangerous drivers is not switched off.",
            OffText = "Microsoft's list of dangerous drivers is switched off, so Windows loads drivers attackers are known to use.",
            WhatChanges = "Windows refuses to load drivers on Microsoft's list of dangerous drivers. Takes effect after a restart.",
            MayBreak = "Very old hardware tools with such a driver stop working."
        },
        new()
        {
            Id = "plain-passwords", Title = "Passwords Kept Out of Memory",
            KeyPath = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", ValueName = "UseLogonCredential",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true, StatusWhenOff = HealthStatus.Critical,
            OnText = "Windows does not keep your sign-in password readable in memory.",
            OffText = "Windows keeps your sign-in password readable in memory. Attackers switch this on to steal passwords.",
            WhatChanges = "Windows stops keeping your password readable in memory. Takes effect at the next sign-in.",
            MayBreak = "Nothing on a home PC. Only very old company servers need it."
        },
        new()
        {
            Id = "old-network-signin", Title = "Old Network Sign-in Methods",
            KeyPath = Lsa, ValueName = "LmCompatibilityLevel",
            OnValue = 5, OnFrom = 3, MaxValue = 5, IsOnWhenNotSet = true,
            OnText = "Windows does not send passwords with the old, easily cracked methods.",
            OffText = "Windows may send passwords over the network with old methods that are easy to crack.",
            WhatChanges = "Windows uses only the newer sign-in method (NTLMv2) for shared folders and printers.",
            MayBreak = "Network drives from before about 2008 may refuse the sign-in."
        },
        new()
        {
            Id = "installer-elevation", Title = "Installers Cannot Take Over Windows",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows\Installer", ValueName = "AlwaysInstallElevated",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true, WeakOnlyWithUserValue = true, StatusWhenOff = HealthStatus.Critical,
            OnText = "Installer files do not get administrator rights on their own.",
            OffText = "Any installer file gets full administrator rights without asking.",
            WhatChanges = "Installer files ask for permission again before they get administrator rights.",
            MayBreak = "Company software that installs itself silently may ask for permission."
        },
        new()
        {
            Id = "remote-registry", Title = "Remote Registry Service",
            KeyPath = @"SYSTEM\CurrentControlSet\Services\RemoteRegistry", ValueName = "Start",
            OnValue = 4, OnFrom = 3, MaxValue = 4, IsOnWhenNotSet = true,
            OnText = "Other computers cannot change this PC's settings through the Remote Registry service.",
            OffText = "The Remote Registry service starts with Windows, so other computers can reach this PC's settings.",
            WhatChanges = "The Remote Registry service no longer starts. Takes effect after a restart.",
            MayBreak = "Company tools that manage PCs from another computer."
        },
        new()
        {
            Id = "printer-drivers", Title = "Printer Drivers Need Permission",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", ValueName = "RestrictDriverInstallationToAdministrators",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Printer drivers can only be installed with administrator permission.",
            OffText = "Printer drivers install without permission. Attackers used this in the PrintNightmare attacks.",
            WhatChanges = "Installing a printer driver asks for administrator permission.",
            MayBreak = "Adding a network printer may show a permission prompt."
        },
        new()
        {
            Id = "guest-shares", Title = "No Shared Folders Without Sign-in",
            KeyPath = @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", ValueName = "AllowInsecureGuestAuth",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Connecting to shared folders without a sign-in is not explicitly allowed.",
            OffText = "This PC connects to shared folders without checking who runs them, so a fake one can feed it files.",
            WhatChanges = "Windows refuses shared folders that do not ask for a sign-in.",
            MayBreak = "Network drives or media boxes set up without a password. Give them a user name and password first."
        },
        new()
        {
            Id = "secure-prompt", Title = "Permission Prompt on a Protected Screen",
            KeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", ValueName = "PromptOnSecureDesktop",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Administrator prompts appear on a protected screen other programs cannot touch.",
            OffText = "Administrator prompts appear on the normal desktop, where other programs can imitate or cover them.",
            WhatChanges = "The screen dims for administrator prompts, and other programs cannot touch them.",
            MayBreak = "Some remote help tools cannot show the prompt to the helper."
        },
        new()
        {
            Id = "cloud-protection", Title = "Defender Cloud Check",
            ValueName = "MAPSReporting", OnValue = 2, OnFrom = 1, MaxValue = 2, IsOnWhenNotSet = false,
            OnText = "Microsoft Defender checks unknown files with Microsoft, which catches new malware sooner.",
            OffText = "Microsoft Defender does not check unknown files with Microsoft, so brand-new malware is found later.",
            WhatChanges = "Microsoft Defender sends details about suspicious files to Microsoft for a quick check.",
            MayBreak = "Nothing stops working. Microsoft receives information about suspicious files."
        },
        new()
        {
            Id = "network-protection", Title = "Block Dangerous Websites in Every App", IsExtra = true,
            ValueName = "EnableNetworkProtection", OnValue = 1, MaxValue = 2, IsOnWhenNotSet = false,
            OnText = "Microsoft Defender blocks known dangerous addresses in every app.",
            OffText = "Only your browser warns about dangerous websites. Other apps can still connect to them.",
            WhatChanges = "Microsoft Defender blocks connections to known scam and malware addresses in every app, not only the browser.",
            MayBreak = "A wrongly listed website may be blocked. Defender shows a message when that happens."
        },
        new()
        {
            Id = "folder-protection", Title = "Ransomware Protection for Your Folders", IsExtra = true,
            ValueName = "EnableControlledFolderAccess", OnValue = 1, MaxValue = 4, IsOnWhenNotSet = false,
            OnText = "Unknown programs cannot change files in Documents, Pictures and similar folders.",
            OffText = "Any program you run can change or lock your documents and pictures.",
            WhatChanges = "Only trusted programs may change files in Documents, Pictures, Videos, Music and Desktop.",
            MayBreak = "Games and lesser-known apps may fail to save until you allow them in Windows Security > Ransomware protection."
        },
        new()
        {
            Id = "autoplay", Title = "No AutoPlay for USB Sticks and Discs", IsExtra = true,
            KeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", ValueName = "NoDriveTypeAutoRun",
            OnValue = 255, MaxValue = 255, IsOnWhenNotSet = false,
            OnText = "Nothing opens by itself when you plug in a drive.",
            OffText = "Windows may offer to open things when you plug in a drive.",
            WhatChanges = "Nothing opens or asks when you plug in a USB stick, phone or disc.",
            MayBreak = "You open drives yourself in File Explorer."
        },
        new()
        {
            Id = "name-lookup", Title = "No Name Requests to Strangers on the Network", IsExtra = true,
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", ValueName = "EnableMulticast",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Windows does not ask the whole network when it cannot find a name.",
            OffText = "When Windows cannot find a name it asks every device nearby, and a fake answer can collect your password.",
            WhatChanges = "Windows stops asking every device on the network for unknown names (LLMNR). Takes effect after a restart.",
            MayBreak = "On some small networks you must type the address of another PC instead of its name."
        },
        new()
        {
            Id = "script-files", Title = "Script Files Do Not Run", IsExtra = true,
            KeyPath = @"SOFTWARE\Microsoft\Windows Script Host\Settings", ValueName = "Enabled",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Double-clicking a .js or .vbs file no longer runs it.",
            OffText = "Double-clicking a .js or .vbs file from an email runs it straight away.",
            WhatChanges = "Script files such as .js and .vbs no longer run when opened. Websites are not affected.",
            MayBreak = "Old installers, printer tools and company sign-in scripts that use such files."
        },
        new()
        {
            Id = "remote-assistance", Title = "No Remote Assistance Invitations", IsExtra = true,
            KeyPath = @"SYSTEM\CurrentControlSet\Control\Remote Assistance", ValueName = "fAllowToGetHelp",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Nobody can be invited to control this PC through Remote Assistance.",
            OffText = "Remote Assistance invitations are allowed. Scammers ask people to send one.",
            WhatChanges = "Remote Assistance invitations stop working. Quick Assist and other help apps are not affected.",
            MayBreak = "Family or support staff cannot help through Remote Assistance."
        }
    ];

    public static ProtectionSetting? Find(string? id) => All.FirstOrDefault(s => s.Id.Equals(id, StringComparison.Ordinal));

    /// <summary>Checks a requested change. Returns the reason to refuse it, or null when it is allowed.</summary>
    /// <param name="previous">Null to switch the protection on; otherwise the old value to put back.</param>
    public static string? ValidateChange(string? id, string? previous)
    {
        if (Find(id) is not { } setting) return "This protection setting is not in the catalog.";
        if (previous is null) return null;
        if (previous == NotSet) return setting.IsDefenderPreference ? "A Defender preference always has a value." : null;
        return int.TryParse(previous, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value <= setting.MaxValue
            ? null
            : "The previous value is not one Windows uses for this setting.";
    }
}
