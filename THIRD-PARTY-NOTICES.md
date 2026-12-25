# Third-Party Notices & Credits

LocalGuard is open-source software licensed under **GPL-3.0**. All third-party **runtime** NuGet dependencies use permissive licenses (MIT, Apache-2.0, or SIL OFL) and are enforced via an explicit allowlist in [`scripts/build-release.ps1`](scripts/build-release.ps1).

---

## Runtime Dependencies

Versions match [`Directory.Packages.props`](Directory.Packages.props).

| Package | Version | License | Upstream Credit / Role |
| :--- | :---: | :--- | :--- |
| `.NET 10 Runtime & BCL` | `10.0` | MIT | Microsoft — Core runtime, cryptography, and cross-platform APIs |
| `Avalonia` | `12.2.2` | MIT | AvaloniaUI — Cross-platform desktop UI framework |
| `Avalonia.Desktop` | `12.2.2` | MIT | AvaloniaUI — Desktop windowing and platform backends |
| `Avalonia.Fonts.Inter` | `12.2.2` | MIT / SIL OFL 1.1 | Rasmus Andersson / AvaloniaUI — Inter UI typeface |
| `Semi.Avalonia` | `12.2.0` | MIT | Irihi Technology — Semi Design control styles and themes |
| `Irihi.Ursa` | `2.3.2` | MIT | Irihi Technology — Desktop chrome (`UrsaWindow`), notifications, and dialogs |
| `Irihi.Ursa.Themes.Semi` | `2.3.2` | MIT | Irihi Technology — Semi theme integration for Ursa |
| `Lucide.Avalonia` | `0.2.36` | ISC / MIT | Lucide Contributors — Crisp vector iconography |
| `CommunityToolkit.Mvvm` | `8.4.2` | MIT | .NET Foundation — Source-generated MVVM commands and observable properties |
| `Microsoft.Data.Sqlite` | `10.0.16` | MIT | Microsoft — Local SQLite persistence |
| `Microsoft.Extensions.DependencyInjection` | `10.0.16` | MIT | Microsoft — Dependency injection container |
| `System.Management` | `10.0.16` | MIT | Microsoft — User-mode Windows WMI/CIM queries |

---

## Build, Static Analysis, Testing & Packaging Tools

These tools are **never bundled** into the LocalGuard runtime output (`PrivateAssets="all"` enforced by `scripts/build-release.ps1`).

| Tool / Package | Version | License | Role |
| :--- | :---: | :--- | :--- |
| `Meziantou.Analyzer` | `3.0.362` | MIT | Compile-time security, reliability, and style analysis |
| `SonarAnalyzer.CSharp` | `10.38.0.16364` | LGPL-3.0 (build-time only) | Compile-time bug, vulnerability, and code-smell analysis |
| `Microsoft.CodeAnalysis.BannedApiAnalyzers` | `5.6.0` | MIT | Blocks banned unsafe APIs listed in `BannedSymbols.txt` |
| `Microsoft.NET.Test.Sdk` | `18.13.0` | MIT | Test host integration |
| `Avalonia.Headless` | `12.2.2` | MIT | Opens the window without a screen in tests |
| `xunit.v3.mtp-off` | `4.0.4` | Apache-2.0 | Unit, security, and regression testing |
| `xunit.runner.visualstudio` | `4.0.2` | Apache-2.0 | xUnit VSTest runner |
| `coverlet.collector` | `10.1.1` | MIT | Code coverage instrumentation |
| `CycloneDX .NET Tool` | Restored via `dotnet-tools.json` | Apache-2.0 | Generates `bom.json` Software Bill of Materials |
| `Inno Setup 6` | CI build tool | Inno Setup License | Compiles Windows `LocalGuard-Setup-*-win-x64.exe` installer |

---

## Public Security & Advisory Data Sources

LocalGuard performs **no** background telemetry. When a user explicitly refreshes vulnerability data, LocalGuard supports:

| Source | License / Terms | How LocalGuard Uses It |
| :--- | :--- | :--- |
| **[CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** | U.S. Public Domain | Cached locally to flag actively exploited vulnerabilities |
| **[NVD](https://nvd.nist.gov/)** and **[CVE List](https://github.com/CVEProject/cvelistV5)** | Public domain / CVE terms of use | Known vulnerabilities in the daily security list. This product uses NVD data but is not endorsed or certified by the NVD |
| **[EPSS](https://www.first.org/epss/)** | Free to use with credit to FIRST | Chance of attack for each vulnerability |
| **[LOLDrivers](https://www.loldrivers.io/)** | Apache-2.0 | Names and shortened file hashes of drivers attackers use. Reduced from the original |
| **[endoflife.date](https://endoflife.date/)** | MIT | Until when makers fix each version line |
| **[Scoop Main](https://github.com/ScoopInstaller/Main) and [Extras](https://github.com/ScoopInstaller/Extras)** | Unlicense | Newest version, address and SHA-256 of installers on makers' own servers |
| **[WinGet community catalog](https://github.com/microsoft/winget-pkgs)** | MIT | Names and makers of apps, to connect them with the records above |
| **[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)** | (c) The Spamhaus Project SLU, free of charge with its copyright and date kept | Networks of known attackers. The PC downloads the list after a click, and each firewall rule carries the date and the copyright |
| **[IEEE Registration Authority](https://standards-oui.ieee.org/)** | Public register | Which maker a hardware address belongs to. A shortened copy is inside LocalGuard |
| **[OSV.dev](https://osv.dev/)** | Apache-2.0 | Opt-in batch queries by package name + version only (zero device identifiers) |

---

## Rules Adapted From Other Projects

| Project | License | What was adapted |
| :--- | :--- | :--- |
| **[Bulk Crap Uninstaller](https://github.com/Klocman/Bulk-Crap-Uninstaller)** | Apache-2.0 | How uninstall commands are read, where leftovers are looked for, and which folders never belong to one app (`ProgramCommand.cs`, `LeftoverNames.cs`, `LeftoverFinder.cs`). Rewritten: only exact names count, and nothing is deleted |
| **[Scoop](https://github.com/ScoopInstaller/Scoop)** | Unlicense or MIT | How its recipes name the newest file, its hash and the page it was found on (`ScoopReader.cs`) |
| **[Winget-AutoUpdate](https://github.com/Romanitho/Winget-AutoUpdate)** | MIT | Idea only: ask the package manager again after each update, and act when it did not work |
| **[Xeol](https://github.com/xeol-io/xeol)** | Apache-2.0 | Idea only: compare a version with a version line by as many parts as the line has |
| **[HardeningKitty](https://github.com/scipag/HardeningKitty)** | MIT | Registry paths and safe values of Windows protections (`ProtectionCatalog.*.cs`). Chosen for home PCs and described anew |
| **[Harden Windows Security](https://github.com/HotCakeX/Harden-Windows-Security)** | MIT | Second source for the same values, and the numbers of the Defender attack rules |
| **[osquery](https://github.com/osquery/osquery)** | Apache-2.0 (chosen of its two licenses) | Where browsers keep their extensions and how on and off are decided (`BrowserExtensions.cs`) |
| **[UniGetUI](https://github.com/Devolutions/UniGetUI)** | MIT | A list of apps may name apps but never carry commands, and apps that cannot be installed are listed too (`SetupInstaller.cs`) |
| **[czkawka](https://github.com/qarmin/czkawka)** (`czkawka_core`) | MIT | Finding the biggest files (`SpaceFinder.cs`) |
| **[WinGet CLI](https://github.com/microsoft/winget-cli)** | MIT | The translated words for *Release Notes* (`WhatsNewReader.cs`) |
| **[Sifty](https://github.com/avatGit/sifty)** | MIT | Which folders of browsers and apps are only caches (`CachePlaces.cs`) |
| **[Sophia Script](https://github.com/farag2/Sophia-Script-for-Windows)** | MIT | How Windows' Disk Cleanup is given one job (`WindowsCleanup.cs`) |

---

## Open-Source Inspirations & Acknowledgments

LocalGuard is a clean, original C#/.NET implementation. We gratefully credit the open-source projects and utilities whose architecture and workflow ideas inspired parts of our design — **no code was copied from GPL projects**:

- **[Topgrade](https://github.com/topgrade-rs/topgrade)** (`GPL-3.0`) — Inspired universal multi-ecosystem CLI upgrading, `--dry-run`, and exclusion concepts.
- **[UniGetUI](https://github.com/Devolutions/UniGetUI)** (`MIT`) — Inspired structured `IPackageManager` abstractions, non-truncated WinGet metadata, and per-package rollback/skip workflows.
- **[Ultimate Updater](https://github.com/wbgcoding/UltimateUpdater)** (`MIT`) — Inspired unified Windows maintenance safety classifications, restore-point safeguards, and privilege separation.
- **[UpdateEverything](https://github.com/briankronberg/UpdateEverything)** (`MIT`) — Inspired isolated per-step execution and unattended scheduling patterns.
- **[mise](https://github.com/jdx/mise)** (`MIT`) — Inspired reproducible runtime version management and pinning integration.
- **[CC Switch](https://github.com/farion1231/cc-switch)** — Inspired AI coding CLI visibility, MCP workspace awareness, and duplicate/PATH conflict checks.
- **[Microsoft PowerToys](https://github.com/microsoft/PowerToys)** (`MIT`) — Reference pattern for local named-pipe privilege-separated helper IPC.
- **[Harden-Windows-Security](https://github.com/HotCakeX/Harden-Windows-Security)** (`MIT`) — Reference patterns for Windows Defender, ASR, LSA, HVCI, and Authenticode posture checks.
- **[osquery](https://github.com/osquery/osquery)** (`Apache-2.0`) — Inspired normalized cross-platform host telemetry modeling.
- **[WinUtil](https://github.com/ChrisTitusTech/winutil)** (`MIT`) — Reference for safe, transparent Windows repair workflows.
