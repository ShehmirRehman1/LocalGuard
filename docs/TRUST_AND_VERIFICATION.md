# Trust, Verification & Audit Gates

For a desktop utility that inspects your PC and requests administrator permission for repairs or updates, **trust must be verifiable — not assumed**. This document explains every static analyzer, banned-API rule, automated test gate, supply-chain check, outbound network domain, optional license verifier, and honest limitation in LocalGuard.

---

## 1. How to Audit LocalGuard in 5 Minutes

Whether you are a developer or asking an AI agent to review this repository before running it, start with these ten files. They hold the only place that asks Windows for administrator rights, the gate every administrator action passes, and all direct outbound HTTP logic. The actions themselves are in the other files of [`src/LocalGuard.Broker/`](../src/LocalGuard.Broker), the only program that runs as administrator:

| File | Responsibility |
| :--- | :--- |
| [`src/LocalGuard.Platform/BrokerClient.cs`](../src/LocalGuard.Platform/BrokerClient.cs) | The **only** file containing `Verb = "runas"` elevation; creates per-session named pipes and authenticates peer PID |
| [`src/LocalGuard.Broker/BrokerRequestRules.cs`](../src/LocalGuard.Broker/BrokerRequestRules.cs) | Decides what may be asked: only actions in the `BrokerActionId` list, and only with a target and version of a safe form |
| [`src/LocalGuard.Broker/BrokerCommands.cs`](../src/LocalGuard.Broker/BrokerCommands.cs) | The fixed command behind each package, repair and settings action (never arbitrary shell strings) |
| [`src/LocalGuard.Broker/BrokerExecutor.cs`](../src/LocalGuard.Broker/BrokerExecutor.cs) | Checks every request against the rules first, then runs its steps in order and reports each one |
| [`src/LocalGuard.Platform/Adapters/PackageRegistryHttpClient.cs`](../src/LocalGuard.Platform/Adapters/PackageRegistryHttpClient.cs) | Direct public package metadata HTTP client (bounded 30s timeout, 8 MB response cap, user-triggered only) |
| [`src/LocalGuard.Core/Advisories/LocalAdvisoryService.cs`](../src/LocalGuard.Core/Advisories/LocalAdvisoryService.cs) | Combines the signed list with the opt-in OSV.dev lookup for developer packages (zero device identifiers) |
| [`src/LocalGuard.Core/Advisories/Feed/HoleFeedStore.cs`](../src/LocalGuard.Core/Advisories/Feed/HoleFeedStore.cs) | Downloads the signed daily security list. Same file for everyone, no information about the PC is sent, and a list with a wrong signature or an older date is refused |
| [`src/LocalGuard.Core/Updates/AppUpdateService.cs`](../src/LocalGuard.Core/Updates/AppUpdateService.cs) | Opt-in GitHub Releases app update checker & SHA-256-verified installer downloader (fail-closed against `checksums.txt`, strict host allowlist, zero telemetry) |
| [`src/LocalGuard.Platform/Makers/MakerUpdateService.cs`](../src/LocalGuard.Platform/Makers/MakerUpdateService.cs) | Downloads one installer from its maker after a click. The content must match the signed list and the signer must match the installed app, or it is deleted unopened |
| [`src/LocalGuard.Core/Logging/RecordedHttp.cs`](../src/LocalGuard.Core/Logging/RecordedHttp.cs) | The **only** place that creates an HTTP client. It writes each request to the log and counts it for the report |

Copy-paste commands to verify claims yourself:

```powershell
# Confirm there is only ONE elevation call site (Verb = "runas")
git grep -n "runas" -- src/

# Confirm there is only ONE place that creates an HTTP client (the FeedBuilder is a separate tool that is not shipped)
git grep -n "new HttpClient(" -- src/ ":!src/LocalGuard.FeedBuilder"

# Confirm every hardcoded URL in src/ matches Section 5 below
git grep -n -E "https?://" -- src/

# Confirm zero TODO/FIXME/NotImplementedException stubs in src/
git grep -n -E "NotImplementedException|TODO|FIXME" -- src/
```

---

## 2. Compile-Time Linters, SAST & Banned API Gates

Every build runs with `TreatWarningsAsErrors=true`, `Deterministic=true`, `AnalysisLevel=latest-all`, `EnforceCodeStyleInBuild=true`, and `AvaloniaUseCompiledBindingsByDefault=true` (see [`Directory.Build.props`](../Directory.Build.props)).

| Gate | Tool / Config | What It Blocks at Compile Time |
| :--- | :--- | :--- |
| **Security & Reliability SAST** | `Meziantou.Analyzer`, `SonarAnalyzer.CSharp`, `.NET 10 Analyzers` | Resource leaks, SQL injection, weak cryptography, async deadlocks, unsafe deserialization, and empty catch blocks |
| **21 Enforced Error Rules** | [`.editorconfig`](../.editorconfig) | `RS0030`, `CA2000`, `CA2100`, `CA1849`, `CA5350`, `CA5351`, `CA5359`, `CA5364`, `CA5386`, `CA5391`, `CA5392`, `CA5394`, `CA5397`, `CA5398`, `MA0009`, `MA0049`, `S108`, `S2486`, `S3869`, `S6966`, `S2183` |
| **Banned Unsafe APIs** | `BannedApiAnalyzers` + [`BannedSymbols.txt`](../BannedSymbols.txt) | `BinaryFormatter` (CWE-502), `MD5`, `SHA1`, raw `Process.Start(string, string)` shell concatenation, and `Regex` constructors without explicit timeout (ReDoS prevention) |
| **GitHub CodeQL (C#)** | [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml) | Continuous static security scanning on pushes, pull requests, and weekly schedule (`codeql-action@v4`) |

---

## 3. Automated Test & Design-System Gates

Continuous integration ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) compiles Release with **zero warnings** and runs **more than 1,000 hermetic tests** (`Category!=Integration`) on **`windows-latest`**, **`ubuntu-latest`**, and **`macos-latest`** (plus **`1` live-machine smoke test** tagged `Category=Integration` for local hardware verification):

| Test Suite Layer | What It Verifies |
| :--- | :--- |
| **Broker & IPC Security** | Strict `BrokerActionId` allowlist, pipe-name regex validation (`LocalGuard.Broker.<32hex>` / macOS `lgb.<16hex>`), path traversal & symlink/reparse-point blocking, authenticated named-pipe handshake, rogue-PID rejection, single-UAC batching, exact Windows Update and driver targeting by GUID (`WindowsDriverInstall` accepts nothing but one update GUID), protection changes limited to the settings and values in `ProtectionCatalog.cs` (`ProtectionTurnOn`, `ProtectionUndo`), `winget.exe` resolution limited to `Program Files\WindowsApps`, Chocolatey only from a folder that belongs to the administrators, and child processes without .NET code-loading variables and with PowerShell modules only from administrator folders (`ElevatedProcess.cs`) |
| **Core Security & Logic** | `SecretRedactor` (tokens, private keys, credentials), the single SQLite schema, `VersionStabilityFilter`, offline ECDSA P-256 signature verification, CSV/HTML XSS neutralization, and snapshot diffing |
| **Update Trust** | Restore point and low-disk checks on every update path, installed-version verification, cancel-safe history, and failed checks never shown as "up to date" |
| **Platform & Adapters** | Safe cache cleanup (max-age & symlink blocking), `PathRepairService` safety (preserving env vars, UNC, and unmounted drives), and strict argument validation across all 33 package manager adapters |
| **UI Security & Fail-Closed Confirmation** | Without a window that can ask, every change is refused. Only actions that change nothing run without a question, one change runs at a time, and a list of apps can never carry commands |
| **Design-System Guardrails (`DesignSystemAuditTests`, `ContrastTests`)** | No loose colours, font sizes, corner sizes or raw times in a view, no unused styles, and text that is readable on its surface |
| **Pages (`*PagesTests`, `PageViewTests`, `WholeWindowTests`)** | What each page says for a given scan, that unknown is said as unknown, every button, the keyboard, names for screen readers, and Back |
| **Documents (`DocumentsTests`)** | Versions, colours, file names, counts and button names in these documents match the code |
| **Live Machine Smoke Test (`Category=Integration`)** | Isolated from CI runners; executed locally to confirm full end-to-end offline discovery on real hardware |

### How the Window Is Tested
- Tests open the real window without a screen, walk through every page and compare what is on it with the scan.
- All README pictures are drawn by `WholeWindowTests.TheShowcase_IsDrawn` from **100% synthetic in-memory data** (`MainViewModel.LoadSyntheticDemoSnapshot()`), never from a personal computer.

---

## 4. Supply-Chain & Release Integrity Gates

Every tagged release ([`.github/workflows/release.yml`](../.github/workflows/release.yml)) passes:

1. **Runtime Dependency Allowlist:** [`scripts/build-release.ps1`](../scripts/build-release.ps1) fails the build if any unapproved package appears in `Directory.Packages.props` or any `src/*.csproj`.
2. **Zero Analyzer / Test Leakage:** `PrivateAssets="all"` is enforced on build-only tools, and publish output is scanned to guarantee zero `Meziantou`, `Sonar`, `BannedApi`, `coverlet`, `xunit`, or `Roslyn` DLLs ship to users.
3. **NuGet CVE Scan:** CI runs `dotnet list LocalGuard.sln package --vulnerable --include-transitive` and fails on any known vulnerability.
4. **Automated Dependency Updates:** [`.github/dependabot.yml`](../.github/dependabot.yml) groups minor/patch updates weekly across `nuget` and `github-actions` while holding `.NET 11` major jumps until the target framework moves past `.NET 10`.
5. **CycloneDX SBOM (`bom.json`):** Generated on every CI run and attached to every GitHub Release.
6. **SHA-256 Checksums (`checksums.txt`):** Generated for every downloadable release asset (`.exe`, `.zip`, `bom.json`).
7. **GitHub Build Provenance Attestation:** Signed via `actions/attest-build-provenance@v2` so users can cryptographically verify downloads originated from this repository's workflow:
   ```powershell
   gh attestation verify .\LocalGuard-Setup-1.0.0-win-x64.exe --repo ShehmirRehman1/LocalGuard
   ```

---

## 5. Exact Network & Privacy Disclosure

LocalGuard operates **offline by default**. It makes **zero** background telemetry calls, has no user accounts, and sends no device identifiers. Outbound HTTPS calls occur **only** when the user starts them, or through a background check or schedule the user has turned on. Both are off by default. After an update or another change LocalGuard scans again, and that scan goes online only if the one shown before it did.

For notifications LocalGuard registers its name with Windows for this account only (`HKCU\Software\Classes\AppUserModelId\LocalGuard`). Uninstalling removes it.

### Direct HTTPS Endpoints in Source Code (`src/`)

| Domain | Source File | Trigger & Data Sent |
| :--- | :--- | :--- |
| `github.com` / `release-assets.githubusercontent.com` | `HoleFeedStore.cs` | *Update List*, or an online check when the saved list is about a day old — anonymous HTTPS GET of `hole-feed.lghf` from this repository (16 MB cap, ECDSA P-256 signature checked before the content is read) |
| `api.osv.dev` | `LocalAdvisoryService.cs` | Opt-in OSV.dev advisory lookup — package name + version only (zero machine/user IDs) |
| `pypi.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public package metadata and release date GET (`User-Agent: LocalGuard/1.0.0`, 30s timeout, 8 MB cap) |
| `crates.io` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public crate metadata and release date GET |
| `api.nuget.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public NuGet version index and release date GET |
| `registry.npmjs.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public npm package metadata and release date GET |
| `www.powershellgallery.com` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public PSGallery OData v2 GET |
| `marketplace.visualstudio.com` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public VS Code extension metadata POST |
| `proxy.golang.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public Go module `@latest` GET |
| `api.github.com` | `AppUpdateService.cs` | Opt-in *Check for Updates* (or opt-in Online Scan toggle) — public GitHub Releases metadata GET (zero device/user identifiers, 8s timeout, 2 MB cap) |
| `github.com` / `objects.githubusercontent.com` / `release-assets.githubusercontent.com` | `AppUpdateService.cs` | Explicit user click on *Update Now* only — downloads `checksums.txt` + `LocalGuard-Setup-X.Y.Z-win-x64.exe`, strictly verified with SHA-256 after download and again right before launch. The file stays locked until the installer has its permission |
| `www.spamhaus.org` | `NetworkActions.cs` in the administrator helper | Explicit user click on *Block Them* or *Update List* only — anonymous HTTPS GET of `drop_v4.json` and `drop_v6.json`, no redirects, size cap, at most one new list per day. Every line must be a public network of a plausible size, or the whole list is refused |
| The maker's own server, named in the confirmation window (for example `download.kde.org` or `github.com`) | `MakerUpdateService.cs` | Explicit user click on *Download and Open* only — anonymous HTTPS GET of the one installer named in the signed list (2 GB cap). The maker sees a normal download from your internet address. Nothing about the PC or its apps is sent |

### How the Daily Security List Is Made

[`.github/workflows/hole-feed.yml`](../.github/workflows/hole-feed.yml) runs once a day on GitHub. It downloads public records (NVD, the CVE Program, CISA KEV, FIRST EPSS, the LOLDrivers list from `www.loldrivers.io`, end-of-support dates from `endoflife.date`, the Scoop recipes from `github.com/ScoopInstaller`, and the WinGet catalog from `cdn.winget.microsoft.com`), keeps the apps and Windows releases in [`data/advisories/products.json`](../data/advisories/products.json), signs the result, and publishes one small file. Comparing that file with your apps, Windows build and driver files happens only on your PC. LocalGuard itself never contacts these sources. The job refuses to publish when a source is old, missing or suddenly smaller, or when the key is not the one built into the app. Apps without records are listed as *could not be checked*, never as safe, and a list older than a week is never shown as all clear. This product uses NVD data but is not endorsed or certified by the NVD.

Which apps are in the list is decided by files in `data/advisories`: `products.json` is written by hand, `products-found.json` is made by `LocalGuard.FeedBuilder find-apps` from WinGet's public index and read by a person before it is committed, and `products-rejected.json` names wrong connections with the reason. The daily job never adds apps by itself.

In addition:
- **Safer website lookups:** after *Turn On* under *Network > Website lookups*, Windows asks Quad9 (`9.9.9.9`, `149.112.112.112`, `2620:fe::fe`, `2620:fe::9`, encrypted through `dns.quad9.net`) for the address of every website. Quad9 then sees these names. LocalGuard itself asks once for `quad9.net` as a test. Off by default. *Undo* puts back the servers from before.
- **Your own network:** only after *This is my network* is switched on, a scan asks the router and the devices in it (UPnP, and one empty message to each address nearby). These requests go through `RecordedHttp.CreateHomeClient`, which refuses every address outside of private networks. *Find Names* asks the lookup server of the PC for the names of the shown addresses.
- **Local Package Managers / OS Updates:** Running *Check for Updates* or *Update Selected* invokes locally installed tools (`winget`, `choco`, `npm`, `pip`, Windows Update, etc.), which contact their own official repositories.
- **Release dates:** `ReleaseDateLookup.cs` asks when a version came out, through `PackageRegistryHttpClient.cs` and the hosts above, and runs `winget show` for WinGet packages. It runs only during an online check, and not at all when waiting is set to 0 days.
- **Apps LocalGuard cannot update:** `WinGetAdapter.Uncovered.cs` runs `winget list` and `winget search --source winget` during an online check. WinGet searches its downloaded copy of the list on this PC. The Microsoft Store source is left out, because it would receive the app names.
- **Updates from makers:** `MakerReleaseReader.cs` puts an installer in the daily list only when it is on its maker's own server, the same app of the same maker is in the WinGet catalog, and both count versions the same way. Servers where anyone can put files are refused. On the PC, `MakerUpdateService.cs` compares the SHA-256 with the signed list and the signer with the installed copy, keeps the file locked until the installer has started, and starts it as the normal user, so Windows itself asks for permission. An unsigned app or download is never opened. The signature check does not ask the internet whether a certificate was withdrawn.
- **Drive health:** `NvmeHealthReader.cs` opens each drive with no read or write rights and asks only for its health page. The drive serial number is hashed to tell drives apart; the serial itself is never stored or exported.
- **Uninstalling:** an app's own uninstaller is started by the normal app, never by the administrator helper, so Windows asks and names the maker. `ProgramCommand.cs` accepts only an existing local `.exe` that is not a script host, or an MSI product number. Leftovers are renamed, not deleted. The helper moves only a program's own folder in Program Files (`ProgramFolderRules.cs`), checks itself that no installed app or service points to it, and moves it through an open handle, so a folder swapped for a link is noticed (`CheckedFolderMove.cs`). It turns off a firewall rule only when the rule lets something through, its program is gone, and it is not one of Windows (`FirewallRules.cs`). The id of the rule is handed to Windows as a value and never as part of a script, ids with wildcards are refused, and the helper reads back whether it worked (`FirewallRuleActions.cs`).
- **Browser extensions:** `BrowserExtensions.cs` opens the settings file of each browser profile, which also holds personal data, and takes only the extension records from it. Nothing else is kept, logged or shown. It never opens an extension folder on another computer.
- **Setup lists:** an opened list can come from anyone. LocalGuard takes only source, name and version from it, and `WorkstationManifestService.Ids.cs` refuses every name that does not have the exact form of its source. The list of names is shown before anything is installed.
- **Pages of Windows:** *Open in Windows* can open only the settings pages and system tools that are written down in `WindowsPages.cs`. No address is put together from data of the PC.
- **Release notes** are text from the maker. They are shown as plain text without hidden characters, and only `https` pages can be opened.
- **Without administrator rights:** Microsoft Store apps, apps that WinGet installed only for your account, and PowerShell modules in your own folder are changed by the normal app. The helper has no action for them. For PowerShell modules of the whole PC it loads modules only from protected folders of Windows and Program Files.
- **Cleaning:** `CachePlaces.cs` is the complete list of folders LocalGuard may empty for you. `WindowsCleanup.cs` holds the few Windows folders the administrator helper may clean; a request cannot name a folder. `OldFileCleanup.cs` deletes each file through an open handle after checking its real place.
- **Protection changes:** `ProtectionCatalog.Defaults.cs` and `ProtectionCatalog.Extras.cs` list every Windows setting `ProtectionTurnOn` and `ProtectionUndo` may write. The helper takes only an entry name and, for an undo, a number that entry allows. The old value is saved on this PC before the change.
- **Automatic sign-in check:** LocalGuard looks whether Windows has a readable saved password, and reports only yes or no. The password is never shown, logged or stored.
- **Browser Release-Notes Links:** `VersionStabilityFilter.cs` constructs official package info URLs (`winstall.app`, `community.chocolatey.org`, `npmjs.com`, `pypi.org`, `crates.io`, `nuget.org`, `powershellgallery.com`, `marketplace.visualstudio.com`, `formulae.brew.sh`, `rubygems.org`, `packagist.org`). These URLs are **never fetched by LocalGuard** — they open only in your default browser if you explicitly click *Release Notes*.

All inventory snapshots, audit trails, SQLite history, and exported reports remain strictly on-device (`%LOCALAPPDATA%\LocalGuard\` on Windows, `~/.local/share/LocalGuard/` on macOS/Linux). All exports (AI Brief, HTML, JSON, CSV, Markdown, text, PDF, support bundle) go through one privacy filter (`ReportData.Create`). By default it hides the user name, the device name, local network addresses, hardware addresses, Windows account numbers and e-mail addresses. Secrets are always hidden. Each report says how much was hidden, which checks failed, and which servers LocalGuard contacted. See [HONEST_RECORDS.md](HONEST_RECORDS.md). The software manifest contains package names and versions only.

---

## 6. About `OfflineLicenseService` (Offline-Only Optional Tier Check)

Reviewers inspecting [`src/LocalGuard.Core/Licensing/OfflineLicenseService.cs`](../src/LocalGuard.Core/Licensing/OfflineLicenseService.cs) will see a `LicenseTier` enum (`Personal`, `Pro`, `Team`) and an embedded Base64 key (`DefaultPublicKeySpkiBase64`). Here is exactly what it is:

- **Free & Unrestricted by Default:** The `Personal` edition is active out of the box with **zero** feature locks, **zero** accounts, and **zero** sign-in prompts under the **GPL-3.0** license.
- **100% Offline Public-Key Verification:** It checks optional `LG1.<payload>.<signature>` keys locally using an **ECDSA P-256 public verification key only** (no private signing key ships with the client).
- **Zero Phone-Home:** It makes **zero** network calls and performs no license server activation or heartbeat.

---

## 7. Honest Current Limitations

Transparency includes stating what is **not** yet complete:

- **One main tester:** LocalGuard has been tried on two PCs so far, a real one and a clean test PC. [FEATURES.md](FEATURES.md) says for each feature whether it ran on a real Windows or only in tests.
- **Code Signing:** LocalGuard is not yet Authenticode code-signed, so Windows SmartScreen may display an *"Unknown publisher"* warning. Always verify downloads with `checksums.txt` or `gh attestation verify` first.
- **Interactive UAC End-to-End Automation:** Automated tests verify broker allowlists, named-pipe auth, and fail-closed confirmation paths, while live Windows UAC click-through prompts require manual human approval.
- **macOS and Linux are experimental:** Windows 11 received full live screenshot and UIAutomation verification. macOS and Linux are continuously compiled and tested in GitHub Actions CI (`macos-latest`, `ubuntu-latest`) for core/provider/hermetic correctness, though native macOS/Linux desktop installers and pixel audits are not yet packaged.
