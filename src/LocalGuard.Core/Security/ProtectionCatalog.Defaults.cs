using LocalGuard.Core.Models;

namespace LocalGuard.Core.Security;

public static partial class ProtectionCatalog
{
    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string FileSharing = @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";
    private const string Session = @"SYSTEM\CurrentControlSet\Control\Session Manager";

    /// <summary>Safe on a fresh Windows. When one is off, something switched it off.</summary>
    private static ProtectionSetting[] SafeDefaults() =>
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
            Id = "automatic-updates", Title = "Automatic Windows Updates",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", ValueName = "NoAutoUpdate",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true, StatusWhenOff = HealthStatus.Critical,
            OnText = "No setting stops Windows from getting its security updates by itself.",
            OffText = "A setting stops Windows from getting updates by itself, so security holes stay open. Some tuning tools set this.",
            WhatChanges = "Windows looks for updates by itself again.",
            MayBreak = "Windows downloads updates in the background and asks for restarts."
        },
        new()
        {
            Id = "processor-holes", Title = "Protection Against Processor Holes",
            KeyPath = Session + @"\Memory Management", ValueName = "FeatureSettingsOverride", WeakOnlyWithValue = "FeatureSettingsOverrideMask",
            OnValue = 0, OnFrom = 4, MaxValue = 3, IsOnWhenNotSet = true,
            OnText = "Windows' protection against processor holes such as Spectre and Meltdown is not switched off.",
            OffText = "Protection against processor holes such as Spectre and Meltdown is switched off. Some tools do this to gain a little speed.",
            WhatChanges = "Windows protects against known processor holes again. Takes effect after a restart.",
            MayBreak = "Older processors may get a little slower."
        },
        new()
        {
            Id = "old-password-copy", Title = "No Weak Copy of Your Password",
            KeyPath = Lsa, ValueName = "NoLMHash",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true, StatusWhenOff = HealthStatus.Critical,
            OnText = "Windows does not store passwords in the old form that is cracked in seconds.",
            OffText = "Windows also stores passwords in a very old form that is cracked in seconds.",
            WhatChanges = "Windows stops storing the weak copy. It disappears when you next change your password.",
            MayBreak = "Only devices from the time of Windows 98 need it."
        },
        new()
        {
            Id = "readable-network-password", Title = "Passwords Never Sent Readable",
            KeyPath = FileSharing, ValueName = "EnablePlainTextPassword",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true, StatusWhenOff = HealthStatus.Critical,
            OnText = "Windows never sends a readable password to a shared folder.",
            OffText = "Windows may send your password readable over the network to a shared folder.",
            WhatChanges = "Windows refuses to send readable passwords to shared folders.",
            MayBreak = "Very old network drives that cannot do better."
        },
        new()
        {
            Id = "account-names", Title = "Account Names Hidden From Strangers",
            KeyPath = Lsa, ValueName = "RestrictAnonymousSAM",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Nobody can ask this PC for its account names without signing in.",
            OffText = "Anyone on the network can ask this PC for its account names without signing in.",
            WhatChanges = "Windows gives account names only after a sign-in. Takes effect after a restart.",
            MayBreak = "Nothing on a home PC."
        },
        new()
        {
            Id = "nameless-access", Title = "No Shares Without a Name",
            KeyPath = @"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters", ValueName = "RestrictNullSessAccess",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Other computers cannot reach the shares of this PC without a name.",
            OffText = "Other computers can reach shares of this PC without giving a name.",
            WhatChanges = "Windows asks every computer that wants a share for a name. Takes effect after a restart.",
            MayBreak = "Very old programs that share data without a sign-in."
        },
        new()
        {
            Id = "crash-takeover", Title = "Protection Against Taken-Over Error Handling",
            KeyPath = Session + @"\kernel", ValueName = "DisableExceptionChainValidation",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Attackers cannot misuse the error handling of older programs.",
            OffText = "A protection of older programs against attacks (SEHOP) is switched off.",
            WhatChanges = "Windows checks the error handling of 32-bit programs again. Takes effect after a restart.",
            MayBreak = "A few very old programs with copy protection."
        },
        new()
        {
            Id = "library-search", Title = "Safe Search for Program Parts",
            KeyPath = Session, ValueName = "SafeDllSearchMode",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = true,
            OnText = "Programs look for their parts in Windows before they look in the current folder.",
            OffText = "Programs load parts from the current folder first, so a planted file next to a document can take over.",
            WhatChanges = "Programs look in Windows folders first. Takes effect after a restart.",
            MayBreak = "Very old programs that rely on the unsafe order."
        }
    ];
}
