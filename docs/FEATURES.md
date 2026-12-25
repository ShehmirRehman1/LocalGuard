# LocalGuard features

Everything LocalGuard does today, checked against the code on 2026-12-24. Planned work is not listed here.

**Tested** means built and covered by automated tests.
**Proven live** means the real change was run from start to finish on a clean Windows 11 test PC, and its result was checked there.
**Not proven live** means built and tested with stand-ins, but the real change has not yet been run on a real Windows machine from start to finish.

Windows 10 and 11 are supported. macOS and Linux build and pass tests, but are experimental.

## See what is installed

| Feature | State |
| :--- | :--- |
| List installed software from 24 Windows sources, plus programs that no package manager owns | Tested |
| Find the same program installed more than once | Tested |
| Show which package managers work and which could not be read | Tested |
| Show command-line AI tools, their add-on servers and disk use, and turn an add-on server off with a backup | Tested |
| Save the apps of this PC as a setup list, open it on another PC, see what is missing and install it with one permission prompt | Proven live on one PC with WinGet, Chocolatey, npm, pnpm, pipx, uv, .NET tools and Scoop. Not tried between two PCs |

Programs that no package manager owns are listed, and can be uninstalled with their own uninstaller. For apps in the makers' part of the daily list, LocalGuard can fetch the maker's installer. After an online scan, the Updates page names them.

## Find vulnerabilities

| Feature | State |
| :--- | :--- |
| Match installed apps to known vulnerabilities by exact version, on the PC. The signed list covers 854 apps with vulnerability records: 79 set up by hand, 775 connected by a program and read through once | Tested |
| Warn about apps and versions whose maker stopped fixing them, with the date and where to go next. Dates are known for 42 apps, among them Office, Java, Python, Node.js, Flash and Skype | Tested |
| Say whether Windows itself is missing security patches, and how many known vulnerabilities that leaves open | Tested |
| Find drivers that attackers are known to use, by the exact content of the file | Tested |
| Show how likely an attack is in the next 30 days | Tested |
| Mark vulnerabilities that attackers already use | Tested |
| Say which version fixes the vulnerability, and whether the update on offer is enough | Tested |
| Show since when a vulnerability is on this PC, and which vulnerabilities went away in the last year and why | Tested |
| Name every app that could not be checked. A missing or week-old list never shows as all clear | Tested |
| Optional online lookup for developer packages (OSV.dev) | Tested |
| Warn when Windows itself no longer gets fixes | Tested |

A driver that shares only its name with a bad one is not reported. Windows releases outside the list, such as Insider builds, are shown as not checked. Company PCs that take patches without restarting may be shown as missing patches they already have.

A job on GitHub renews the signed list every day. The app downloads it and checks its signature before using it: proven live.

## Check Windows protection

| Feature | State |
| :--- | :--- |
| 33 checks: antivirus, tamper and unwanted-app protection, firewall, UAC, SmartScreen, Secure Boot, TPM, BitLocker, memory integrity, LSA protection, SMBv1, Windows Update, Remote Desktop, exploit protection, dangerous driver blocking, passwords in memory, old network sign-in, installer rights, remote registry, printer drivers, open shared folders, protected permission prompt, Defender cloud check, automatic Windows updates, protection against processor vulnerabilities, weak password copies, readable network passwords, account names shown to strangers, shares without a sign-in, error handling of older programs, safe search for program parts, automatic sign-in, built-in accounts | Tested |
| One more check with permission: risky places the antivirus was told to ignore | Reading them is proven live, judging them is tested |
| Defender attack surface reduction rules, each with its current mode | Tested |
| Startup programs, services and scheduled tasks, with signature checks. 54 kinds of places, with a warning for those that are empty on a normal PC | Tested |
| List browser extensions of 17 Chromium browsers and versions and of Firefox, with their origin and far-reaching permissions. Their code is not examined | Tested, reading works live with Chrome and Edge |
| Turn on: firewall, unwanted-app blocking, LSA protection, core attack surface rules in audit mode. Turn off SMBv1 | Proven live, except SMBv1, which was already off |
| Fix 17 of these checks with one click, and undo it later | Proven live for 16. The Defender cloud check was already on |
| Turn on 18 extra protections, each with what may stop working and an undo: dangerous websites, ransomware folder protection, AutoPlay, network name requests, script files, Remote Assistance, stricter Defender cloud check, lock screen messages, suggested hotspots, printer access, and 8 Defender attack rules (programs from email, Office files starting programs, script downloads, disguised scripts, sign-in secrets, drivers with known vulnerabilities, unknown programs from USB sticks, ransomware) | Proven live: each one that was off was turned on and undone, and Windows had exactly the old values afterwards. What each protection then blocks was not tried |
| Defender quick scan and signature update | Proven live. The signatures were already the newest |

## Guard the network

Windows does the blocking, so it works while LocalGuard is closed. LocalGuard has no driver of its own. It cannot stop a password typed into a new fake website, a brand-new server of attackers, or a router that is itself taken over.

| Feature | State |
| :--- | :--- |
| Block the networks of known attackers (Spamhaus DROP list) in both directions, and stop it again. The blocked networks can be read and searched | Tested. The real list was read, the firewall was not changed on a real PC yet |
| Lock the PC in public networks, and open it again | Tested, not tried on a real PC yet |
| Safer website lookups with Quad9, encrypted where Windows can do it. Goes back by itself when there is no answer, and with Undo | Tested, not tried on a real PC yet |
| Programs that are online now and where they are connected, renewed every 3 seconds while the page is open | Reading works live |
| Cut one program off from the network, and give it back | Tested, not tried on a real PC yet |
| Firewall permissions, with those of programs that are gone and new ones. Remove them, and bring them back under Leftovers | Reading works live. Turning rules off and on is proven live |
| Lock of the Wi-Fi, a copy without a password nearby, a weaker lock or another router than before | Reading works live, noticing changes is tested |
| Saved Wi-Fis without a password, and forgetting them | Reading works live, forgetting is tested |
| Who finds websites for this PC, detours of web traffic (proxy), and a finding when either changes | Reading works live |
| What the router lets in from the internet, opened by devices themselves (UPnP), its maker and model. Only in your own network | Tested, finding the router works live |
| Devices in your network with their maker, and a finding for a new one. Only in your own network | Tested |
| Programs that wait for connections, and changed web addresses (hosts file) | Tested |

## Update

| Feature | State |
| :--- | :--- |
| *Fix All* on Home: installs what is safe to install and turns on missing protections, after one question that names each step | Tested |
| Check every source for updates, only when asked | Tested |
| Choose what to update, preview without changes, cancel midway | Tested |
| Skip one version, pin a version, or exclude a package | Tested |
| Choose all updates or only security fixes, and whether preview versions count | Tested |
| Leave out preview versions, and hold back tools that are in use | Tested |
| Run updates with one permission prompt per batch | Proven live with WinGet. The prompt itself was accepted automatically |
| Update apps installed only for your account without administrator permission | Proven live with WinGet 1.29. Older WinGet versions do not say which apps these are, and then the update asks for permission |
| Say what the Windows permission window will show before it appears | Tested |
| Check the installed version after each update | Proven live with WinGet, Chocolatey, Scoop, npm, pnpm, Bun, Deno, pip, pipx, uv, mise, .NET tools, Go, Cargo, Composer, RubyGems, VS Code extensions and PowerShell modules |
| Install Windows updates | Proven live with one security update, also after the restart |
| Offer driver updates from Windows Update. Never ticked for you, and never part of a scheduled run | Proven live with one driver |
| Wait 3 days (or 0 to 30) before taking a brand-new version. Windows, browser and known vulnerability updates do not wait | Tested |
| Stop retrying an update after 3 failures in a row, say why, and let you allow it again | Tested |
| Show apps whose installed version WinGet cannot read, and leave the choice to you | Tested |
| Name open apps before their update. If allowed, ask them to close, never by force, and open them again | Proven live: an app closed after its question was answered, was updated and opened again. An app that stayed open was left alone and named |
| Quit apps that only show an icon next to the clock, update them and open them again. They are asked, never forced | Proven live |
| Say when the old version of an app is still running after its update | Tested |
| Name desktop apps that LocalGuard cannot update | Tested on a real PC |

Release dates come from each package source, so a publisher could state a wrong one. Where no date is given, waiting starts the day LocalGuard first sees the version. An app that releases a new version more often than the waiting time stays on hold until you update it by hand or shorten the wait.

## Undo

| Feature | State |
| :--- | :--- |
| Restore point before changes, when System Restore is on | Proven live |
| Go back to the previous version, for 17 of 26 Windows sources, and check that it is really back | Proven live with all 17 |
| Undo history | Tested |
| Restore the user PATH from its automatic backup | Tested |

## Find your way

| Feature | State |
| :--- | :--- |
| Search every page, app, problem and setting from anywhere (Ctrl+K) | Tested |
| Open the right page of Windows for what only Windows can change | Tested. The addresses were compared with those inside Windows 11 |
| Use everything with the keyboard, with names for screen readers | Tested |

## Clean and repair

| Feature | State |
| :--- | :--- |
| Clean developer caches, temporary files over 7 days old and crash dumps over 14 days old, with sizes first | Proven live. Browser and app caches: tested |
| Empty the caches of Chrome, Edge, Brave, Vivaldi, Opera, Firefox and Thunderbird, and of apps such as Discord, Slack or VS Code. Only when the app is closed. Cookies, sign-ins, passwords and history are never in the list | Proven live with Edge, open and closed. The others are tested with test folders |
| Empty prepared graphics of games, and old Windows error reports | Tested with test folders, sizes measured live |
| Clean Windows temporary files, crash images, error reports, shared update copies and update downloads older than 30 days, with administrator permission | Proven live, except the update downloads: the test PC has none that old. Only old files went; new files and everything behind links stayed |
| Show and empty the Recycle Bin of all drives, with its own button and warning | Proven live |
| Remove the previous Windows after a big update, through Windows' own Disk Cleanup, and check that it is gone | Not proven live. The test PC never had an earlier Windows |
| Find the biggest files and folders of an account or a drive. Nothing is deleted | Tested, works live |
| Check after an update whether the app still starts, and put the old version back if not | Proven live with two apps that were broken on purpose during their update: one damaged, one crashing. A scheduled run only names the problem |
| Name apps that crash since their update, from Windows' crash records | Tested, reading the records works live |
| Updates from the maker's own server for 282 apps, with a check of content and signer | Proven live with one app. A file with other content and a file from another signer were refused |
| Show the maker's release notes for WinGet and Chocolatey updates before installing | Tested, works live with WinGet |
| Uninstall apps that come with Windows, such as Outlook or Weather, listed by the names people know | Listing: proven live. Uninstalling Store apps: proven live with another app |
| Uninstall, for 19 of 26 Windows sources | Proven live with 18 of them. GitHub CLI extensions are not proven live, they need a GitHub login |
| Uninstall of any other desktop app with its own uninstaller, and a check that it is gone | Proven live with three apps and three kinds of uninstallers |
| Uninstall several apps in one go, without questions where that is certain | Proven live with six apps: Windows Installer, Inno Setup, NSIS, and one that shows its own window |
| Forgotten firewall rules, compatibility settings and empty folders of an uninstalled app | Turning rules off, on and deleting them: proven live. Zoom left four rules behind |
| Leftovers of an uninstalled app: find, move aside, put back, delete for good. Not covered: registry entries for all users, services, tasks, shortcuts for all users, and things on other drives | Find, move aside and put back: proven live. Delete for good: proven live with a settings folder, tested for program folders |
| Repair Windows files (SFC, DISM) and optimize the system drive | Proven live: a damaged Windows file and its damaged spare copy were found, named and repaired |
| Find and clean broken entries in the user PATH | Tested |

## Hardware

| Feature | State |
| :--- | :--- |
| Processor, memory, graphics, drives, battery wear, network adapters | Tested |
| Drive wear, temperature and errors. NVMe drives need no permission | Tested |
| The same for SATA drives, with permission | Not proven live. The test PC has no such drive |
| Drive health over time: warns when wear speeds up, errors grow or spare blocks run low | Tested |
| Drivers: by kind, age, missing signatures | Tested. The kinds were not read on a real PC yet |
| Back up drivers | Proven live. Putting them back is done with Windows itself and was not tried |
| Crashes and unexpected shutdowns | Tested |

## Automate, record and share

| Feature | State |
| :--- | :--- |
| Scheduled scans and updates. When an update needs administrator rights, Windows asks at that moment | Proven live with WinGet. A missed scan was made up for about 9 minutes after sign-in. Running on battery is set in Windows, but was not tried |
| Put off scheduled updates on battery or metered internet | Tested |
| Tray icon and background checks | Proven live |
| Notification when attackers use a vulnerability in one of your apps, once per vulnerability. Needs the background check, which is off by default | Proven live |
| History of scans and actions, with comparison between scans | Tested |
| Every scan records what was checked, what could not be, and why. Home and all reports show it | Tested |
| A page with every check, its result and reason, and a page with the log | Tested |
| My data: everything LocalGuard keeps on this PC, shown inside the app | Tested |
| Web report: only what needs attention, with the clicks for each | Tested |
| Full report (JSON): everything a scan collected, what to do first, held-back updates and a guide to the whole app for an AI | Tested |
| Short reports (PDF, text, Markdown) that say what they leave out, an app list (CSV), and a support bundle with the full log | Tested |
| Log of every scan, check, command, internet request and change, kept 90 days | Tested |
| AI brief: the same help in a short form to paste into a chat, with names and local paths removed by default | Tested |
| Command line: scan, update, preview, filter, clean, notify | Tested |
| Update LocalGuard itself with one click, with a file fingerprint check. It closes only when the installer has permission, and opens again by itself | Proven live with a rehearsal from 0.7.0 to a test version, also with the permission refused |

## Privacy and safety

- No account, no analytics, no advertising.
- The window never runs as administrator. A separate helper does only actions from a fixed list.
- Every outside address is listed in [TRUST_AND_VERIFICATION.md](TRUST_AND_VERIFICATION.md).
- Scan history stays in one local database. It is not encrypted.
