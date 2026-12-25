# Changelog

All notable changes to LocalGuard are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.1] — 2026-12-24

### Changed
- **The message after cleaning is short,** such as "2.6 GB freed. 3 open apps kept their files." What happened to each place is under *Storage > Cleaned lately*.
- **The Recycle Bin stands above the temporary files** when something is in it, with its own *Empty* button, because *Clean* does not touch it.

### Fixed
- An app that is open while cleaning is no longer shown as a problem.

## [1.5.0] — 2026-12-24

### Changed
- **Fewer screens:** a click unfolds a thing where it is. Only a list opens as a page of its own, at most one below the menu.
- **A problem is solved where it is shown:** what it is about and the button that solves it are right below it, instead of behind a button to another page.
- **Updates by where they come from:** one list for each source this PC has, such as WinGet, npm or Windows. What LocalGuard cannot do alone is on the first page. Held back updates are one line for each reason.
- **Each thing has one home:** choices about updates are only in *Settings*, updated apps and the way back only in *Activity*.
- **On or off is a switch** everywhere, with one line that says what it does. It springs back when the change did not happen. The question before a change lists what may stop working.
- **One row, one job:** a row is a switch, or it opens. Its button stands at the right edge and stays there when the row is opened. The arrow stands before the name.
- **How dangerous a problem is** is a small meter with one word, and what to do stands above it.
- **Vulnerabilities are called vulnerabilities,** everywhere in the app.
- **Every row that opens says something new.** Facts that were already on the row are gone from inside, and rows with nothing more to say no longer open.
- **Extensions of VS Code have their real names,** such as "Prettier" instead of "esbenp.prettier-vscode".
- **What unfolds is easy to read:** facts side by side, what is new as short points in two columns, web pages as small buttons. It comes into sight by itself.
- **Always, Skip this one or Never:** the choice for the updates of an app is one click. "Stay at this version" is gone, because it did the same as "Never".
- **A new version that waits says until when,** such as "Waits until Dec 26".
- **Much less to read:** settings that are fine are only named, and sentences are short.
- **"Show More" is a clear button** that says how many rows it brings.
- **What is not known has its own sign,** a question mark, like every other state.
- **A scan shows its steps** and what each one found.
- **What was checked can be read:** each check lists the things it looked at.
- **All apps** are grouped by where they came from.
- **What starts with Windows** is one line for each maker. Names lose their codes, such as "Google Chrome Auto Launch" instead of a name with 32 letters and digits.
- **Drivers** are grouped by what they are for.
- **Questions list names one below the other**, no longer in one sentence with commas.
- **Messages lead somewhere:** a click opens the page they are about. The message after a scan and the Windows notification count the same problems as Home.
- "Show More" appears only when the window is full, and never hides something that can be chosen.

### Added
- **My data:** *Settings > My data* shows everything LocalGuard keeps on this PC, with sizes.
- **The list of known attackers** can be read in the app, and tells whether an address is on it.

### Removed
- **License key:** the app never needed one.

### Fixed
- Arrows at the edge of opened rows are no longer cut off.
- A new version of LocalGuard with another database layout no longer says that scans were lost. *Activity* has the record.

## [1.0.0] — 2026-12-24

### Added
- **Network, a new part of the app:** what gets blocked, how safe the network you are in is, and which programs use it. Windows itself does the blocking, so it goes on while LocalGuard is closed. Each change asks first and can be undone.
  - **Known attackers:** one click blocks the networks on the public DROP list of Spamhaus, which belong to criminals, in both directions. The list is checked line by line before it is used, and a list that is over a month old is a finding.
  - **Lock in public networks:** in cafés and hotels no other device can reach the PC.
  - **Safer website lookups:** Quad9 finds websites and refuses the harmful ones, encrypted where Windows can do it. Off until you turn it on. The page says that Quad9 then sees which websites you open. When Quad9 does not answer in a network, everything goes back by itself.
  - **Online now:** which program talks to where at this moment, with a button that cuts it off from the network and one that gives it back.
  - **Firewall permissions:** programs that the firewall lets others reach. Those of programs that are gone go with one click, also with *Fix All*. A new one is a finding.
  - **This Wi-Fi, your router, devices:** how good the lock is, signs of a fake Wi-Fi, what the internet can reach in your network, and every device with its maker. A new device is a finding. The router and the devices are only asked in a network that you marked as yours.
  - **Saved Wi-Fis:** finds those without a password that the PC joins by itself. One click forgets them.
- **What's New:** each WinGet and Chocolatey update can show the maker's own release notes before you install it, in all languages WinGet speaks. The old *Release Notes* button opened a general page about the package, so it is now called *Web Page*.
- **Setup lists for a new PC:** *This PC > List of my apps* saves the apps of this PC to a file. On another PC, *Install All* installs the missing ones, and Windows asks for permission once. A new scan checks that each one is there. Apps no source can install are named too, so none is forgotten.
- **Big files:** *Storage > Big files* shows the biggest files and folders of your account or a whole drive. It deletes nothing.
- **Browser extensions:** *Security > Browser add-ons* lists the extensions of every profile of Chrome, Edge, Brave, Opera, Vivaldi, Chromium, Yandex, Comet and Firefox, with where each came from and what it may do, such as reading all websites or your cookies. One that is on and did not come from a store is a finding.
- **Deeper cleaning:** caches of seven browsers and mail programs, of apps such as Discord or VS Code, prepared graphics of games, and old Windows error reports. None of these is ticked for you, except old error reports. An app that is open keeps its cache. Cookies, sign-ins, passwords and history are never touched.
- **More to clean:** Gradle downloads of Android and Java projects, package copies and crash reports of browsers, and old extension installers of VS Code and similar editors. None of them is ticked for you.
- **Recycle Bin:** *Storage* shows what is in it on all drives, and can empty it with its own button and its own warning. It is never part of the other cleaning. If the bin changes while the question is open, nothing is deleted.
- **Remove the previous Windows:** when `C:\Windows.old` exists, *Storage* offers to remove it through Windows' own Disk Cleanup, and checks afterwards that it is gone.
- **Hidden startup places:** LocalGuard now also looks where normal lists do not: programs that see your password at sign-in, replaced programs of the sign-in screen, parts of Windows replaced for one account, code loaded into .NET programs, Office add-ins, policy scripts, crash helpers and more. Files signed by Microsoft are left out. A place gets a warning only when it is normally empty or holds only files of Windows.
- **Eight more protection checks:** switched-off automatic updates, switched-off protection against processor vulnerabilities, weak copies of your password, and five more safe defaults that some tools switch off. Each can be fixed with one click and undone.
- **Twelve more extra protections:** eight Defender attack rules and four others, each with what may stop working and an undo.
- **Updates that check themselves:** after an update LocalGuard looks whether the app's program files are whole, and whether the app runs when it is opened again. When an app provably no longer starts (a damaged or missing program, or a crash that Windows recorded), its old version is put back and the broken version is not offered again. Both parts can be switched on the Updates page, including a test that opens every updated app for a moment. Without proof LocalGuard says that it does not know.
- **Apps that crash since their update:** each scan compares Windows' crash records of the 14 days before and after an update, and names apps that only crash since then.
- **Updates straight from the maker:** when a maker offers a newer version than every package manager on this PC, the Updates page lists it under *Need you*. The daily security list carries the newest version, address and content hash of 282 such installers. LocalGuard downloads one only when you click, opens it only if its content is exactly the listed one and it is signed by the same name as your installed copy, and then checks the installed version. The maker's own installer window opens; nothing is installed silently.
- **Uninstall any desktop app:** apps that no package manager owns can now be removed too. LocalGuard opens the uninstaller that came with the app, waits for it, and checks in the Windows list that the app is really gone. An uninstaller that is a script, or that LocalGuard cannot read, is not started; the Windows list of apps opens instead.
- **Uninstall several apps in one go:** tick them under *Apps > All apps*, answer one question, and LocalGuard removes them one after the other. Uninstallers of a known kind run without their own questions. Apps that are open are asked to close first, and if one uninstaller gets stuck, the next is not started.
- **Leftovers, with undo:** after an uninstall LocalGuard lists the program folder, dead shortcuts and settings the app left behind. Only exactly the same name counts, and nothing that another installed app may use. You choose what moves aside, can put it back, and only *Delete for Good* deletes it.
- **Leftovers nobody sees:** firewall rules that still let a removed program through, compatibility settings for programs that are gone, and empty folders of the app or its maker. A rule is only turned off at first and can be turned on again. Rules that block something and the rules of Windows are never touched.
- **LocalGuard updates itself in one click:** *Update*, one question, one Windows prompt. A small window shows the progress and LocalGuard opens again. If you choose No, LocalGuard simply stays open. Before, you had to click through the whole installer.
- **Old downloads of Windows updates are cleaned too:** only those older than 30 days, so an update that still waits is not touched.
- **Apps that come with Windows are listed by the name you know:** "Weather" instead of "Microsoft.BingWeather". Outlook, Teams, Quick Assist and Dev Home were missing and can now be uninstalled too.
- **Apps that no longer get security fixes:** LocalGuard warns when the maker stopped an app, such as Flash, Skype or Office 2016, or a version line, such as Python 3.9. It gives the date and says what to use instead. The dates come with the daily security list.
- **Security list covers 854 apps instead of 65:** a program connects WinGet's public app list with the public vulnerability records. An app counts only when its maker, its name and its version numbering all fit. Findings for these apps say that the app was recognised by name and maker. When Windows shows a shortened version, the app is listed as not checked, not as vulnerable.
- **Vulnerabilities that are gone:** Security > Known vulnerabilities shows since when a vulnerability is on this PC, and lists the vulnerabilities that went away in the last year with both dates, both versions and the reason: the app changed version, was removed, or the list was corrected. If an app list or version could not be read, nothing is called gone.
- **Open apps during updates:** the confirmation names apps that are open. If you allow it, LocalGuard asks them to close, waits up to 45 seconds, and opens them again after the update. It never forces an app to close: one that stays open is skipped. Off until you tick it.
- **Apps next to the clock:** if you let LocalGuard close open apps, it now also quits apps that only show a small icon next to the clock, updates them, and opens them again. They are asked the way Windows asks when you sign out, never forced.
- **"Close and open again":** when the old version of an app is still running after its update, LocalGuard says so.
- **Apps LocalGuard cannot update:** after an online scan the Updates page and the reports name desktop apps that no source knows for certain, with what is known about newer versions. A namesake from another maker is never offered.
- **Alert for attacks:** the check that runs while LocalGuard is in the tray shows a Windows notification when attackers use a vulnerability in one of your apps. Each vulnerability is told once. Everything else stays silent.
- **Every check on a page:** Activity > What was checked lists every check of the last scan with its result, reason and limits, the internet servers contacted, and what LocalGuard never checks.
- **Log page:** Activity > Log shows LocalGuard's own log, newest first, with search and a filter for warnings and errors.
- **More details on every page:** all vulnerability numbers per app and which are used in attacks, whether a driver is signed, how long Windows gets security updates, spare blocks and write errors of drives, battery capacity, the next run and author of scheduled tasks, driver files, AI skill folders, and release dates of updates.
- **Fewer admin prompts:** apps that WinGet installed only for your account are updated, and rolled back, without administrator permission. If it is not certain, LocalGuard still asks.
- **No surprise permission windows:** before Windows asks, LocalGuard says which program the window will name, whether it will be yellow, and why. This now covers every admin action, also creating a restore point and the Defender scan, which used to start right away.
- **What was checked:** every scan keeps a result for each check: fine, problem, could not be checked, does not apply, or skipped, always with the reason. Home and every report show it, and the health score says how many checks it is based on.
- **A web report that says what to do:** it shows only what needs attention, most urgent first, with a small picture of where to click, and what could not be checked. Nothing in it is loaded from the internet.
- **Reports an AI can help with:** the JSON file holds everything a scan collected, and also what to do first, how to undo it, which updates are held back and why, and a guide to every page and button. *Short, for an AI* gives the same help in a short form for a chat. The PDF, text and Markdown versions are short and say what they leave out.
- **A log of every step:** scans, checks, commands, internet requests and changes, with time, result and reason. Lines are numbered so that a missing one shows. Kept 90 days instead of 14.
- **Servers contacted:** each report lists the internet servers LocalGuard contacted, and what LocalGuard never checks.
- **All Python versions are found,** also those missing from the Windows app list.
- **Daily security list:** LocalGuard downloads one small signed file, the same for everyone, and compares it with your apps on your PC. It covers 65 popular apps with exact fixed versions, and marks vulnerabilities that attackers already use.
- **Says whether the update really helps:** After an online check, each finding tells you if the offered update fixes every known vulnerability, only some of them, or if no update was found.
- **Honest coverage:** The Security page shows how many apps were checked and names the ones that could not be. A missing or week-old list is never shown as all clear.
- **Missing Windows patches:** the security list now covers ten Windows 10 and 11 releases, so the Security page says how many known vulnerabilities your Windows build leaves open, and whether the update on offer fixes them.
- **Drivers attackers use:** the content of every driver file is compared with the public LOLDrivers list, on your PC.
- **Chance of attack:** each finding shows how likely an attack is in the next 30 days.
- **More startup places:** 26 more kinds of places where programs can hide, with a warning and a reason for the unusual ones.
- **More protection checks:** 11 new checks. Nine can be fixed with one click and undone later. Antivirus exclusions are checked with permission.
- **Extra protection:** six optional Windows protections can be turned on, each with what may stop working and an undo.
- **Waits before taking brand-new versions:** 3 days by default, 0 to 30 in Settings. Updates for Windows, browsers and known vulnerabilities never wait.
- **Scheduled updates pick their moment:** they are put off while the PC runs on battery or uses metered internet. Metered internet can be allowed in Settings.
- **Stops retrying what keeps failing:** after 3 failures in a row an update is held with its last error, until you click *Allow* or a newer version appears.
- **Unreadable versions are listed:** apps whose installed version WinGet cannot read are shown and left for you to decide.
- **Driver updates:** drivers offered by Windows Update are listed as optional and are installed only if you tick them, after a restore point is requested.
- **Drive health over time:** each scan records drive wear, temperature and errors, and warns when a drive gets worse. NVMe drives are read without administrator permission.

### Changed
- **One way into the administrator helper:** it now takes orders only over one checked, private connection. A second, simpler way in is gone.
- **Fewer false alarms:** a big drive with a lot of room left is no longer called nearly full, and an older administrator check never replaces what the newest scan read itself. Previews of WinGet and Scoop packages are recognised, and a number that only marks a repackaged copy is not an update.
- **What Windows says is read exactly:** apps that you switched off in the Task Manager no longer count as starting, planned tasks of other makers in Windows' own folder are listed, services show who signed them, and a file whose signature could not be looked up is "unknown" instead of "not signed".
- **Package managers are read exactly:** the second table that WinGet prints, held-back packages of Chocolatey and Scoop, and tools without a list of versions are understood, and each says plainly when it could not answer.
- **Updates check themselves more reliably:** each update gets its own two minutes to be checked, a silent server no longer holds a download forever, and one missing answer of Windows no longer ends an installation halfway.
- **PATH cleanup is more careful:** two spellings of the same folder count as one, and an entry with a variable that LocalGuard does not know stays.
- **Plain words in the progress and the records:** steps, results and trends say what happened without technical names.
- **Clearer pages:** the way back has its own row at the same place on every page and no longer touches the title, headings of groups are clearly bigger than their rows, and everything on the right ends on one line.
- **Programs that wait for connections** moved from *Security* to *Network*.
- **A completely new window:** one column, bigger type, and a side menu with eight pages. Each page shows what is wrong first, then what can wait, and everything has a page of its own with its reason and one button. Questions appear inside the window, long lists start short, and *Search* finds every page, app, protection and setting, also by words from its explanation.
- **Fix All:** Home installs the updates that are safe to install and turns on missing protections after one question.
- **Open in Windows:** for what only Windows can change, a button opens the right settings page.
- **Far fewer words:** pages show facts about this PC. Sentences that were the same on every PC are gone, and a test keeps them out.
- **The web report shows the new pages,** with fewer clicks for each step.
- **Newest libraries:** the window toolkit moved from Avalonia 11 to 12, with its themes, and the tests to xUnit 3. A test now checks that every part of the theme that our styles name really exists. Four style rules had never worked, so switches and focused text fields now show the right colors.
- **Two settings in place of seven update modes:** *What to Update* (all updates or only security fixes) and *Also Offer Preview Versions*. Most of the old modes did the same thing. Scheduled updates follow these settings too. On the command line, `--security-only` and `--previews` replace `--profile`.

### Removed
- **Workstation map:** it was saved after every scan and shown nowhere. The warnings about runtime upgrades stay.
- **Work that never reached a screen:** two unused admin actions, and values and buttons that nothing used. A test now fails when something is collected or built but not shown.
- **Limits that nobody was told about:** lists of apps, startup entries, services, updates and packages are no longer cut off without saying so.
- **`crash.log`:** crashes are written to the normal log.
- **Old security sources:** the 45 hand-written version rules, the name-only CISA catalog matching, and the local rule file. The signed list is the only source for apps.
- **Database upgrade steps:** there is one schema. A file with another layout, or a damaged one, is deleted and a new one is started. No copy is kept.

### Fixed
- **LocalGuard has a logo:** the program, the installer, the Start menu, the icon next to the clock, the permission window and notifications showed three different pictures or none. The licenses now come with the download, and the installer no longer asks to accept one.
- **Undo says only what is true:** turning on the firewall, the blocking of unwanted apps and the protection of sign-ins promised an *Undo* button that does not exist. The question now names the place in Windows that switches it off again, also in *Fix All*.
- **One task at a time, also across two copies:** the lock between the window and a scheduled run could stay closed when a task ended on another thread than it began on.
- **`--only` with a misspelled name** updated nothing and reported success. Now it is an error that names the word.
- **A planned run that was already deleted in Windows** can be switched off in LocalGuard. It used to fail each time, and the switch stayed on.
- **Unknown free space is said** before updates, instead of quietly skipping the check of the space.
- **The short reports and the AI brief** say when a part of the scan was switched off.
- **Easier to see:** white text on red buttons was too faint, and the place you type in had no visible frame. Signs have one meaning each: a triangle for *worth a look*, a clock only for *can wait*.
- **One style for times, sizes and ways through Windows** on all pages, reports and questions.
- **Search finds words with a hyphen** when they are typed without one.
- **Linux updates are offered only** when a Linux system is on the PC.
- **The documents name the real versions, colours and buttons.** A test now compares them with the code.
- **One thing at a time:** the Scan buttons on the pages could start while an update or a cleaning was running. Now only one thing runs, and a click in between says what is still going on. Quitting in the middle asks first.
- **A page stays about its own entry:** pages of doors, drives, vulnerabilities, drivers and other lists were found by their number, so after a new scan an open page could show another entry, with a button that acted on it.
- **A lost answer is not a "no":** when the administrator helper ends without an answer, LocalGuard says that it does not know, and keeps the old value of a protection so it can still be put back.
- **Plans that were only partly saved** say so, and name the part.
- **The list of known vulnerabilities** leaves out records that their maker disputes, and those of online services that no PC has. Very old ratings no longer count as critical, and a list with too few attack forecasts is not released.
- **Each app is listed once, under its real name:** an app that WinGet and Windows both know used to count twice, and cut-off names such as "Microsoft Visual C++ 2015-2022 Redist…" are now complete.
- **No network warning for Windows itself:** programs that wait for connections are listed once with all their ports, and those of Windows are apart. The warning now counts only other programs, so it no longer shows on every PC.
- **An update held back by an open app can be tried again** after closing the app, without a new scan.
- **Crashes are grouped by program,** with a link to the app, instead of one line per crash.
- **A full Recycle Bin** can be emptied from the first Storage page.
- **Services can be switched off through Windows:** each one has a button that opens the right window of Windows.
- **Plain dates and names** for drivers, planned tasks, network adapters, AI tools and drive encryption, in place of the raw words of Windows.
- **"Up to date" needs an answer:** when Windows Update did not answer, its row says so instead of "Up to date". When it did, there is no button to install nothing.
- **Python versions side by side** each get their own updates. An update of 3.13 used to be held back when 3.14 came from another package manager.
- **A check that found a problem leads to it,** and a new problem under Activity has the same name and page as on Home.
- **The command line** shows arrows and dashes instead of question marks.
- *Settings > What to Update* always explained *Only security fixes*, whatever was chosen.
- **The line at the top says what LocalGuard waits for:** it was empty during uninstalls and some updates.
- **Uninstalled means gone:** WinGet reports success while the window of an uninstaller is still asking "Are you sure?". LocalGuard now starts the app's own uninstaller itself, waits for it, and says "uninstalled" only when Windows no longer lists the app. Apps from Chocolatey get the same check.
- **Updates that fail because the app is running:** many installers refuse while their app runs, and only say "error". LocalGuard now names that as the likely reason, also for apps that only show a small icon next to the clock or run with administrator rights.
- **Updates WinGet lists but refuses:** WinGet lists the newest version even when its installer cannot replace the installed app, as with Audacity 3 and 4. LocalGuard now offers the newest version that really gets installed, and names the newer one that needs a fresh install.
- **Vulnerabilities without an update:** when the installed version line gets no update, such as Python 3.13 on Windows, LocalGuard now names the newer line that still gets fixes. It used to say only that it found no update.
- **Updates failed on a new Windows:** found by the first real run on a clean Windows 11. WinGet was not told where an app comes from, so it also asked the Microsoft Store, and when the Store did not answer it installed nothing at all. Every WinGet command now names its source. That also keeps another source from handing out an app under the same id.
- **Going back to an old version could install it twice:** WinGet sometimes picked another kind of installer, which put the old version next to the new one, and LocalGuard said the old version was back. It now names the kind of installer the app came from, and changes nothing when no fitting one exists. For every source it then reads which version is really installed before it says that going back worked.
- **A full run did not rescue a broken app:** it noticed the damaged app after its update, but neither said so nor put the old version back, even with someone at the PC. Now it does both, and tests whether apps open if that is switched on. A scheduled run only names the problem when going back would need permission, and opens no apps.
- **Cleaning took new files for old ones:** unpacked files keep the date they had in their archive, so files that arrived today counted as "older than 7 days", also those of a setup that is still running. On a two hour old Windows that was 304 MB. Now the day a file arrived on this PC counts too, for sizes and for deleting.
- **Scheduled runs that never happened:** Windows skipped them on battery without a word, never made up for a run while the PC was off, and could break off a running update when the charger was unplugged. Now a missed run is made up for, nothing is broken off, and LocalGuard itself puts updates off on battery and says so. Save your schedule once more to get this.
- **Untrue words before saving an update schedule:** it said that installed apps never change and showed internal codes. Now it says when, what changes, and that Windows may ask for permission at that moment.
- **The Windows file check said "completed successfully" also when it found damaged files.** Windows gives the same code either way. LocalGuard now names the damaged files, says what was repaired and what to do next, on Windows in any language.
- **Updating Composer packages never worked on Windows.** LocalGuard named the version in a way that its own safety check refuses.
- **pnpm from WinGet and Composer from Scoop were never found**, because LocalGuard looked for one file ending only.
- **The cleaning summary counts only places where something was freed**, and shows what a tool printed only when that tool failed.
- **Cleaning covers four more caches:** downloads of Scoop, Bun, Go modules and Deno.
- **Right after a restart, 10 of 15 sources gave no answer** and their updates were missing, because LocalGuard waited only 8 to 20 seconds. It now waits up to 90 seconds; all sources are asked at the same time.
- **Driver updates were never confirmed:** Windows Update finds no trace of a driver once it is installed. LocalGuard now reads its history as well.
- **Windows updates that wait for a restart were offered again** as if they were not installed. They are now named with "Restart the PC to finish". The list also shows real versions instead of "Current → Latest".
- **An app with a question open was never closed for its update:** Notepad++, for example, asks about its own new version. LocalGuard now asks it to close as soon as the question is answered.
- **The update list was empty after an update:** the scan afterwards did not look online, so everything that was still waiting vanished. It now looks for the same things as the scan before.
- **The result of an update run hid what stayed old:** "1 updated, 77 skipped" is now "1 updated, 2 not updated (Notepad++, PuTTY), 75 left for later", shown as a warning.
- **Deno updates were never found:** Deno words its answer differently now and colours it. LocalGuard took what it could not read for "no update". Colour codes are now removed from every program's answer, and an answer from Deno that cannot be read counts as a failed check.
- **uv tools stayed old after going back once:** uv holds such a tool at its version and still reports success when asked to update it. LocalGuard now installs the newest version instead.
- **Going back did not work for .NET tools and for PowerShell modules of one account.** It does now.
- **mise tools were not removed completely,** and were then still listed as installed. LocalGuard also says which tools the settings of mise hold back.
- **Scoop reports success even when it did nothing.** LocalGuard now looks at Scoop's own list before it says that something was updated, put back or removed.
- **Notifications were never seen:** Windows shows no pop-up for a sender it does not know, so even "attackers are using a vulnerability in one of your apps" went unseen into the notification centre. LocalGuard now introduces itself to Windows. The texts are in plain words, and no longer say "0 updates" when nobody looked for updates.
- **A black window during every administrator action:** closing it would have ended an installation halfway. It is gone.
- **On small screens the title bar was above the screen,** so the window could not be moved or closed with the mouse. The window now always fits.
- **A scan could hang without end** while Windows repaired itself, and *Cancel* did nothing. Windows Update now gets 5 minutes to answer, and *Cancel* works at once.
- **LocalGuard stood in the way of shutting down Windows** while the option to keep running in the tray was on.
- **Updating LocalGuard itself:** it stayed open, so its own installer could not replace it. It now closes, but never in the middle of an update. The text before it no longer promises that history always survives.
- **Setup lists could not install apps made for one account,** such as uv, because WinGet refuses those with administrator rights. They are now installed without.
- **The audit button weakened protection:** *Enable Audit Rules* set all eight Defender attack rules to "only record", also those that were already blocking. Rules that are on now stay as they are.
- **Sign-in protection that could not be undone:** LocalGuard used the setting that is also stored in the PC's firmware and called it reversible. On Windows 11 22H2 and later it now uses the setting that can be switched off again. On older versions it says before that it is hard to undo.
- **Bare numbers instead of reasons:** a failed installation said, for example, "exited with code -1978335226". The known codes of WinGet and Windows Installer are now explained in words, with the number for whoever helps. When Windows needs a restart before a repair or an installation, LocalGuard says that.
- **Setup lists named OneDrive as an app to get by hand,** right next to the OneDrive that WinGet installs.
- **"The previous list was kept"** was shown even when there was no security list yet.
- **Checks that need an app's folder silently left out many apps:** installers often do not write the folder down. LocalGuard now takes it from Windows Installer's own records, or from the program whose icon the app list shows. So it can tell for more apps whether they are open, whether they still start after an update, and who signed them.
- **A package manager without an answer looked like "no updates":** the update run now names it, and the command line ends with exit code 1. When WinGet itself crashes while it only reads, LocalGuard asks once more. A change is never run twice.
- **Windows without Python was "partly checked":** Windows has a python.exe that only advertises the Microsoft Store. LocalGuard no longer takes it for Python.
- **An unanswered permission prompt was called "cancelled by the user":** Windows gives the same answer for No and for a prompt that nobody saw, and the text now says only what is known.
- **WinGet updates itself last:** it cannot be started for a moment while it replaces itself, and the next app in the list failed with "Access is denied".
- **An update that another one brought along is no longer called failed:** what is installed afterwards decides.
- **The command line reports failed updates:** the exit code was 0 even when updates had failed.
- **Restore points:** when System Protection is off, LocalGuard says so in plain words instead of showing a PowerShell error.
- **Updating one app:** when you refuse the permission window, or the old version was put back, LocalGuard says that instead of *Could not update*.
- **Clicking while LocalGuard is busy** says so. Before, the click seemed to do nothing.
- **A driver backup whose files could not be counted** shows *Not counted* instead of *0 packages*.
- **The check in the background** counts from the last online check, not from the start of the program. On a PC that is switched off every day it hardly ever ran.
- **Starting LocalGuard a second time** brings the window that is already running to the front, also when it was hidden in the notification area.
- **"10 failed" was shown as success** because only the last digit was read. Real error texts are also no longer replaced by a guess about the cause.
- **One button that breaks no longer ends the program.** The problem is shown and written to the log.
- **Cleaning with nothing ticked** says so instead of *completed*, and refusing the permission window is no longer shown as a failed repair.
- **Opening files:** LocalGuard opens only its own kinds of reports, and *Open containing folder* works for startup entries that load a DLL or driver. Folders on other computers are not opened.
- **Security page could say the wrong thing:** antivirus and firewall programs from other makers, BitLocker, exploit protection and credential protection are now read from what Windows really reports. When Windows does not say, the check is *Unknown* instead of a guess.
- **Services inside shared Windows processes:** the program file a service really loads is now checked, not only the shared host that runs it.
- **End of support dates:** they follow your Windows build and edition (Home, Pro, Enterprise, Education, LTSC). Windows Server and unknown builds are *Unknown*, no longer *supported*.
- **Checks with several answers** no longer keep only the last one, so a part that failed cannot be hidden by a part that worked.
- **"New" and "resolved" findings:** the same problem described with another number is no longer shown as one new and one solved problem.
- **Old drive and firmware values** are only used together with the time they were read.
- **Duplicates:** two copies of an app hold back an update only when both package managers would change the same installation. Before, separate installations could stay without updates.
- **Setup lists** find the exact app before a similar name, and data saved on this PC keeps its form when secrets are removed from it.
- **Package checks at osv.dev:** a damaged or incomplete answer is an error, no longer *nothing found*.
- **Search path:** *Restore* keeps folders that programs added after the backup, a path with quoted folders is left alone, and LocalGuard checks that Windows really stored the change.
- **Cache cleaning that is stopped half way** is still written down with what was emptied before.
- **Output of tools in other languages** is read with the right character set.
- **Updating one Ruby gem updated all of them:** the command was written so that Ruby ignored the name. Uninstalling a gem never worked for the same reason.
- **Updates that were never found:** GitHub CLI extensions and Rust were read with a pattern that did not fit their real answers. Go tools inside a larger module, and PowerShell modules for Windows PowerShell, are now found too.
- **Updates that did not exist:** Scoop rows about failed installs or held apps, older versions for people who use a pre-release, tools whose version is unknown, and tools you built yourself that share a name with something public are no longer offered as updates.
- **"No" is an answer:** when you refuse Windows' permission window, LocalGuard says that nothing was changed. Before, the updates were shown as failed. When the helper cannot run, each update says why.
- **A check that breaks is not a failed update:** if the check after an update cannot run, the result says that it could not be confirmed.
- **Going back really goes back:** for Ruby gems and PowerShell modules the newer version is removed, because otherwise it would still be used. Rust no longer offers a way back, since it has none.
- **Long installs outside the administrator helper** were stopped after three minutes. They now get one hour.
- **Lists that could not be read** were shown as empty for npm, pnpm, pip, pipx, Composer, mise and the Microsoft Store. They now say so.
- **Fewer permission windows:** Store apps, apps that WinGet installed for your account, and PowerShell modules in your own folder are changed without administrator permission.
- Updates of Store apps and of Linux systems in WSL can now be confirmed. pip can update itself on Windows. The low-space guard of the pipeline looks at the drive Windows is on, also when it is not C:.
- **Large updates are no longer cut off:** the administrator helper stopped every step after ten minutes, also in the middle of an install. Apps now get one hour, Windows updates and drivers three.
- **"Restart to finish" is not a failure:** installers that finished but need a restart were shown as failed. LocalGuard now says that the PC needs a restart.
- **Stop tells the truth:** when you stop a batch, steps that had already finished are still recorded. Before, the last answers of the administrator helper were lost.
- Answers of Windows' repair tool and of WSL were unreadable, because these write another text format.
- **Installing from a list:** installs were stopped after two minutes, too early for tools that are built from source. Success was recorded from the installer's word alone; now a new scan has to find the app. After an install the page no longer jumps to a different list.
- **Cleaning says when it was only partly done:** files in use, open apps, missing tools and places that could not be measured are named. Before, the page always showed success.
- **Safer cleaning as administrator:** each old file is opened first and deleted only if it is really where it was found, so a folder swapped for a link cannot lead elsewhere. Empty folders younger than 7 days stay, because an installer may be about to use them.
- **A test cleaned the real npm cache:** the cleaner now needs its list of places from the caller, so tests cannot reach the real ones.
- Putting an old version back from the Pipeline page left no entry in the activity log and stayed offered in the rollback history. Every way back now goes through one place.
- **History and settings are kept:** since the last database change in this unreleased version, LocalGuard deleted its own history and settings at every second start.
- **A restarted database is announced:** when the local database was damaged or had an older layout, the app now says that it was started again. Before, that message was shown nowhere.
- **"None found" is only said after a finished check:** empty lists of crashes, shutdowns, graphics cards, WSL and others now say when they were not checked, and why.
- **True permission labels:** rollbacks, Defender scans and updates, and scheduled scans were shown as needing no administrator permission. The audit trail now records whether permission was really used.
- **Unknown is no longer shown as fine or as zero:** values that could not be read, such as memory, restore points, hosts entries or a waiting restart, are now shown as unknown. "Up to date" is only said when every source answered.
- **Restart notice:** leftover temporary files no longer count as a waiting restart.
- **Program crashes** are listed by name. Repairing Windows is only suggested when parts of Windows crashed.
- **Comparing scans:** an app list that could not be read no longer looks like removed apps, and a problem is only called solved when it was checked again.
- **Drive encryption** looks at every drive, not only the first one.
- **Old Chocolatey entries** are named as leftovers instead of being reported as a conflict.
- **Warning colors:** warnings inside lists were shown in grey instead of their warning color.
- **Updates run only what you selected:** Excluding or unchecking one Windows update no longer installs it together with the others, and searching the list no longer re-checks updates you unchecked.
- **"Verified" now means checked:** The installed version is read again after each update. If it did not change, or cannot be read, the update is shown as not confirmed.
- **Same protections everywhere:** *Update Selected*, *Update This Package*, the Pipeline, and scheduled runs share one engine, so all of them request a restore point before elevated updates and stop when the system drive has less than 2 GB free. Restore points that Windows silently skips are now reported.
- **Failed checks are visible:** When a package manager cannot answer, the Updates page names it instead of saying everything is up to date. WinGet results are read in any display language.
- **VS Code extension updates:** The Marketplace request returned every release ever made and went over the size limit, so updates were never listed. Only the newest stable version is requested now.
- **Canceling keeps history:** Updates that finished before a cancel keep their rollback and audit records.
- **Fewer false alarms:** Corrected disk read errors no longer trigger the backup warning, and Linux package revisions such as `1.2.3-1` are no longer treated as pre-releases.
- **Honest advisory IDs:** Built-in browser baselines no longer use CVE-style names. Exclusions saved for the old names must be added again.
- **Duplicates page** recommends keeping the same copy that the update planner keeps updating.
- **macOS:** Elevated batches no longer fail their own pipe-name check, and installing one system update no longer installs all of them.

### Security & Privacy
- Every GitHub Action that builds or checks LocalGuard is fixed to one exact version, so a changed one cannot slip in. The build script only accepts the libraries that the project names.
- **Nothing of your account runs as administrator:** the helper drops settings that load code into .NET programs, lets PowerShell load modules only from folders that belong to the administrators, and refuses a Chocolatey that another account could have changed.
- Names and versions that end in a line break are refused everywhere.
- All exports go through one privacy filter. It now also hides the user name outside of folder paths, private network addresses anywhere, Windows account numbers and e-mail addresses, and the report says what was hidden.
- The elevated helper runs `winget.exe` only from the protected `Program Files\WindowsApps` folder, never from the user-writable alias.
- The app installer is hashed again, and locked against changes, right before launch.
- CSV, Markdown, text, PDF, JSON, and support-bundle exports follow the *Anonymize AI Briefs & Reports* setting. Remaining device-name leaks in the HTML report and AI Brief are closed.

## [0.7.0] — 2026-12-18

### Added
- **Opt-In In-App App Updater (Settings → About & App Updates):** Checks public GitHub Releases only when requested (or via an opt-in Online Scan toggle, off by default), displays a dismissible update banner when a newer release exists, downloads `checksums.txt` + installer, and verifies the SHA-256 hash using constant-time comparison before allowing installer launch.
- **Single-Sourced Version (`AppVersionInfo`):** `Program.cs`, `PackageRegistryHttpClient`, and Settings now read the version directly from assembly metadata generated from `Directory.Build.props`.
- **Full CLI-to-GUI Parity Toggles:**
  - Pipeline toggle to **Clean Safe Package Caches After Updates** (`--cleanup`).
  - Windows Scheduled Task toggles for **Check Online Updates** (`--online`), **Send Windows Alert** (`--notify`), **Clean Safe Package Caches** (`--cleanup`), and per-manager **Auto-Update Scope** (`--only`).
- **Automated WinGet Manifest Generation:** Added `scripts/generate-winget-manifest.ps1` and wired it into `.github/workflows/release.yml` so official WinGet `1.9.0` manifests are generated on every release, ready for `microsoft/winget-pkgs` submission once public.

### Security & Verification
- Fail-closed schedule spec validation in `BrokerExecutor.TryParseScheduleSpec` (strict regex + allowlisted option tokens, rejecting conflicting/unknown/injection inputs).
- Strict HTTPS host/path allowlist, redirect validation, 250 MB cap, symlink rejection, and mandatory SHA-256 verification in `AppUpdateService` and `ShellLauncher.LaunchVerifiedInstaller`.

## [0.6.0] — 2026-12-18

Initial public release of **LocalGuard** — a 100% local, zero-telemetry desktop utility for PC health, updates, security posture, duplicate software resolution, cache cleanup, PATH repair, hardware inspection, and system recovery.

### Added
- **macOS Sequoia Dark Design System:** Layered dark surface palette (`#121214` canvas, `#18181A` sidebar, `#1D1D20` cards), centralized `Tokens.axaml` resources, crisp vector shield app/tray icon, and zero-drift converter theming.
- **Unified Shell & Command Palette:** Single sidebar **Device Check** anchor (`Scan PC` + live freshness timer + `Cancel Check`), live top operation progress bar with elapsed timer, keyboard shortcuts (`Ctrl+K` Command Palette, `F5`/`Ctrl+R` quick scan), and locked `960` content width across all 9 sections (0 px header jump).
- **Honest First-Launch & Offline States:** Pre-scan Home shows clear `Not checked yet` status instead of fake scores; Updates stays offline by default with an explicit `Check for Updates` prompt.
- **Structured Dark Confirmation Dialog:** `ActionConfirmationSpec`-driven confirmation modal detailing Target, What Will Happen, Stays Untouched, Permission & Estimated Time, and tailored Undo/Recovery guidance for every elevated or destructive action.
- **Selective Updates & Unified Rules:** Per-item checkboxes (`Update Selected (N)`), cancellable batch updates, chronological Pipeline runner with Dry-Run, and consolidated `Updates → Rules` view synced across Applications and Settings.
- **Security Posture & Startup Audit:** Plain-English posture controls with inline `Check with Admin` on unknown checks, vulnerability advisory matching, Exploit Protection / ASR rules, and searchable collapsible Startup, Services, Scheduled Tasks, and Network Listeners.
- **Applications, Duplicates & AI Workspace:** Click-to-inspect installed app details, active-first package manager diagnostics, duplicate install detection with `Keep (newest)` recommendation, and `WSL & AI` tool/workspace health.
- **Cleanup & Repair:** Reactive `Cache Cleanup` with live MB totals and optional single-UAC consolidated Windows Temp / DISM cleanup, editable `User PATH` cleanup with automatic backup/restore, and `System Repair` (SFC, DISM, TRIM) with live status and output disclosure.
- **Hardware, Recovery & Activity:** Storage capacity bars, CPU load & memory symmetry, connected-first network adapters, driver backup history, System Restore & Windows Scheduled Tasks, click-to-inspect Scan History, Audit Trail, and canonical **Copy AI Brief** / HTML / JSON exports with privacy scrubbing.
- **Zero-Prerequisite Windows Release Packaging:** Self-contained `win-x64` Inno Setup installer (`.exe`), portable archive (`.zip`), SHA-256 `checksums.txt`, CycloneDX SBOM (`bom.json`), and GitHub Build Provenance attestation.

### Security & Verification
- Least-privilege split between standard-user `LocalGuard.App` and typed-allowlist `LocalGuard.Broker` with authenticated named-pipe IPC.
- Strict static analyzers (`Meziantou`, `SonarAnalyzer`, `BannedApiAnalyzers`) enforced with `TreatWarningsAsErrors=true`.
- **215 automated tests** covering domain logic, broker security, design-system guardrails, UX regressions, and live-machine smoke checks.
