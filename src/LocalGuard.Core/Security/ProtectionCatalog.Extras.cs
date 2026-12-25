namespace LocalGuard.Core.Security;

public static partial class ProtectionCatalog
{
    /// <summary>Optional protections that Windows leaves off, because each of them can stop something from working.</summary>
    private static ProtectionSetting[] Extras() =>
    [
        new()
        {
            Id = "network-protection", Title = "Block dangerous websites", IsExtra = true, Topic = "Web and email",
            ValueName = "EnableNetworkProtection", OnValue = 1, MaxValue = 2, IsOnWhenNotSet = false,
            OnText = "Microsoft Defender blocks known dangerous addresses in every app.",
            OffText = "Only your browser warns about dangerous websites. Other apps can still connect to them.",
            WhatChanges = "Microsoft Defender blocks connections to known scam and malware addresses in every app, not only the browser.",
            MayBreak = "A wrongly listed website may be blocked. Defender shows a message when that happens."
        },
        new()
        {
            Id = "rule-mail-programs", Title = "No programs straight from email", IsExtra = true, Topic = "Web and email",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Programs and scripts cannot be started straight from an email.",
            OffText = "Programs and scripts can be started straight from an email.",
            WhatChanges = "Microsoft Defender stops programs and scripts that are opened in a mail app or web mail.",
            MayBreak = "Programs that somebody mails you must be saved first."
        },
        new()
        {
            Id = "rule-script-downloads", Title = "Scripts cannot start downloads", IsExtra = true, Topic = "Web and email",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "d3e037e1-3eb8-44c8-a917-57927947596d",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "A script file cannot start a program that it downloaded.",
            OffText = "A script file can download a program and start it.",
            WhatChanges = "Microsoft Defender stops .js and .vbs files from starting programs they downloaded.",
            MayBreak = "Some old installers and company scripts."
        },
        new()
        {
            Id = "folder-protection", Title = "Ransomware protection", IsExtra = true, Topic = "Ransomware",
            ValueName = "EnableControlledFolderAccess", OnValue = 1, MaxValue = 4, IsOnWhenNotSet = false,
            OnText = "Unknown programs cannot change files in Documents, Pictures and similar folders.",
            OffText = "Any program you run can change or lock your documents and pictures.",
            WhatChanges = "Only trusted programs may change files in Documents, Pictures, Videos, Music and Desktop.",
            MayBreak = "Games and lesser-known apps may fail to save until you allow them in Windows Security → Ransomware protection."
        },
        new()
        {
            Id = "rule-ransomware", Title = "Extra check for ransomware", IsExtra = true, Topic = "Ransomware",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "c1db55ab-c21a-4637-bb3f-a12568109d35",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Programs that look like ransomware are blocked until they are known to be good.",
            OffText = "Unknown programs are not checked extra for signs of ransomware.",
            WhatChanges = "Microsoft Defender checks unknown programs more strictly for ransomware. It needs the Defender cloud check.",
            MayBreak = "Rare and home-made programs may be blocked."
        },
        new()
        {
            Id = "strict-cloud", Title = "Stricter Defender cloud check", IsExtra = true, Topic = "Files and programs",
            ValueName = "CloudBlockLevel",
            OnValue = 2, OnFrom = 2, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Microsoft Defender blocks unknown files when they only look dangerous.",
            OffText = "Microsoft Defender lets unknown files run until it is sure that they are dangerous.",
            WhatChanges = "Microsoft Defender blocks suspicious unknown files sooner. It needs the Defender cloud check.",
            MayBreak = "Rare and home-made programs may be blocked. You can allow them in Windows Security."
        },
        new()
        {
            Id = "rule-office-programs", Title = "Office files cannot start programs", IsExtra = true, Topic = "Files and programs",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "A document cannot start other programs.",
            OffText = "A document with a macro can start any other program. Many attacks begin that way.",
            WhatChanges = "Microsoft Defender stops Word, Excel, PowerPoint, OneNote and Access from starting other programs.",
            MayBreak = "Some company macros and Office add-ins."
        },
        new()
        {
            Id = "script-files", Title = "Script files do not run", IsExtra = true, Topic = "Files and programs",
            KeyPath = @"SOFTWARE\Microsoft\Windows Script Host\Settings", ValueName = "Enabled",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Double-clicking a .js or .vbs file no longer runs it.",
            OffText = "Double-clicking a .js or .vbs file from an email runs it straight away.",
            WhatChanges = "Script files such as .js and .vbs no longer run when opened. Websites are not affected.",
            MayBreak = "Old installers, printer tools and company sign-in scripts that use such files."
        },
        new()
        {
            Id = "rule-hidden-scripts", Title = "Disguised scripts do not run", IsExtra = true, Topic = "Files and programs",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Scripts that hide what they do are blocked.",
            OffText = "Scripts that hide what they do can run.",
            WhatChanges = "Microsoft Defender blocks scripts that look disguised.",
            MayBreak = "Some developer tools and packed scripts."
        },
        new()
        {
            Id = "rule-weak-drivers", Title = "No new vulnerable drivers", IsExtra = true, Topic = "Files and programs",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "56a863a9-875e-4185-98a7-b882c64b5ce5",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Programs cannot put drivers with known vulnerabilities on this PC.",
            OffText = "A program can put a driver with known vulnerabilities on this PC to take it over.",
            WhatChanges = "Microsoft Defender stops programs from saving drivers that attackers misuse.",
            MayBreak = "Some old fan, light and overclocking tools."
        },
        new()
        {
            Id = "autoplay", Title = "No AutoPlay for USB sticks", IsExtra = true, Topic = "USB sticks",
            KeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", ValueName = "NoDriveTypeAutoRun",
            OnValue = 255, MaxValue = 255, IsOnWhenNotSet = false,
            OnText = "Nothing opens by itself when you plug in a drive.",
            OffText = "Windows may offer to open things when you plug in a drive.",
            WhatChanges = "Nothing opens or asks when you plug in a USB stick, phone or disc.",
            MayBreak = "You open drives yourself in File Explorer."
        },
        new()
        {
            Id = "rule-usb-programs", Title = "No unknown programs from USB sticks", IsExtra = true, Topic = "USB sticks",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Unsigned and unknown programs do not start from USB sticks.",
            OffText = "Any program can start from a USB stick.",
            WhatChanges = "Microsoft Defender blocks unsigned or unknown programs on USB sticks and memory cards.",
            MayBreak = "Small portable tools on a USB stick."
        },
        new()
        {
            Id = "rule-password-theft", Title = "Sign-in secrets cannot be read", IsExtra = true, Topic = "Sign-in",
            ValueName = "AttackSurfaceReductionRules", AttackRule = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
            OnValue = 1, OnFrom = 6, MaxValue = 6, IsOnWhenNotSet = false,
            OnText = "Programs cannot read sign-in secrets from the memory of Windows.",
            OffText = "A program with administrator rights can read sign-in secrets from the memory of Windows.",
            WhatChanges = "Microsoft Defender stops programs from reading the memory that holds sign-in secrets.",
            MayBreak = "Usually nothing. Some programs try it without need and work anyway."
        },
        new()
        {
            Id = "lock-screen-messages", Title = "No messages on the lock screen", IsExtra = true, Topic = "Sign-in",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows\System", ValueName = "DisableLockScreenAppNotifications",
            OnValue = 1, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Messages and codes do not show up while the PC is locked.",
            OffText = "Anyone near the PC can read messages and sign-in codes while it is locked.",
            WhatChanges = "Apps show no messages on the lock screen.",
            MayBreak = "You see reminders and calls only after you unlock the PC."
        },
        new()
        {
            Id = "name-lookup", Title = "No name requests to strangers", IsExtra = true, Topic = "Network",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", ValueName = "EnableMulticast",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Windows does not ask the whole network when it cannot find a name.",
            OffText = "When Windows cannot find a name it asks every device nearby, and a fake answer can collect your password.",
            WhatChanges = "Windows stops asking every device on the network for unknown names (LLMNR). Takes effect after a restart.",
            MayBreak = "On some small networks you must type the address of another PC instead of its name."
        },
        new()
        {
            Id = "open-hotspots", Title = "No joining of suggested hotspots", IsExtra = true, Topic = "Network",
            KeyPath = @"SOFTWARE\Microsoft\wcmsvc\wifinetworkmanager\config", ValueName = "AutoConnectAllowedOEM",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Windows does not join open Wi-Fi hotspots by itself.",
            OffText = "Windows may join open Wi-Fi hotspots that it was told to trust.",
            WhatChanges = "Windows no longer joins suggested open hotspots by itself.",
            MayBreak = "You choose public hotspots by hand."
        },
        new()
        {
            Id = "printer-access", Title = "No printer access from outside", IsExtra = true, Topic = "Network",
            KeyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\Printers", ValueName = "RegisterSpoolerRemoteRpcEndPoint",
            OnValue = 2, MaxValue = 2, IsOnWhenNotSet = false,
            OnText = "Other computers cannot reach the printing service of this PC.",
            OffText = "Other computers can reach the printing service as soon as you share a printer or open its queue. That service had many vulnerabilities.",
            WhatChanges = "The printing service answers only this PC. Takes effect after a restart.",
            MayBreak = "Other computers can no longer print through a printer shared by this PC. Your own printing is not affected."
        },
        new()
        {
            Id = "remote-assistance", Title = "No remote assistance invitations", IsExtra = true, Topic = "Network",
            KeyPath = @"SYSTEM\CurrentControlSet\Control\Remote Assistance", ValueName = "fAllowToGetHelp",
            OnValue = 0, MaxValue = 1, IsOnWhenNotSet = false,
            OnText = "Nobody can be invited to control this PC through Remote Assistance.",
            OffText = "Remote Assistance invitations are allowed. Scammers ask people to send one.",
            WhatChanges = "Remote Assistance invitations stop working. Quick Assist and other help apps are not affected.",
            MayBreak = "Family or support staff cannot help through Remote Assistance."
        }
    ];
}
