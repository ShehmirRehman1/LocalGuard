<div align="center">

# LocalGuard

**Privacy-first Windows maintenance & safe patching. Restore points, package-overlap detection, and redacted AI-ready briefs. Zero telemetry.**

A calm, dark desktop app for everyday users and developers who want full visibility and safe control over their Windows PC without bloatware, subscriptions, or cloud tracking.

<p>
  <a href="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/ci.yml"><img src="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/codeql.yml"><img src="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/codeql.yml/badge.svg" alt="CodeQL Security Analysis" /></a>
  <a href="https://github.com/ShehmirRehman1/LocalGuard/releases"><img src="https://img.shields.io/github/v/release/ShehmirRehman1/LocalGuard?include_prereleases&label=beta%20release&color=FF9F0A" alt="Public Beta Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-30D158" alt="License: GPL-3.0" /></a>
  <img src="https://img.shields.io/badge/built%20with-.NET%2010%20%2B%20Avalonia-64D2FF" alt=".NET 10 + Avalonia" />
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20(x64)-1D1D20" alt="Windows 10/11 x64" />
</p>

<p>
  <a href="#download--install-for-everyday-users"><strong>Download Beta</strong></a> ·
  <a href="#visual-tour"><strong>Screenshots</strong></a> ·
  <a href="#key-capabilities"><strong>Features</strong></a> ·
  <a href="#trust-verification--quality-gates"><strong>Self-Audit</strong></a> ·
  <a href="#for-developers"><strong>Build from Source</strong></a>
</p>

> **Public Beta (`v0.7.0`):** LocalGuard is actively in open beta. All screenshots below use **100% synthetic demo data**. Every download is verifiable via SHA-256 checksums, CycloneDX SBOM, and GitHub Build Provenance.

<br />

<img src="docs/assets/screenshots/home.png" alt="LocalGuard Home" width="900" />

</div>

---

## Download & Install (For Everyday Users)

No `.NET` runtime or command-line setup required — both downloads on the **[Releases page](https://github.com/ShehmirRehman1/LocalGuard/releases)** are completely **self-contained**.

| Download | Best For | What You Get |
| :--- | :--- | :--- |
| **`LocalGuard-Setup-0.7.0-win-x64.exe`** *(Recommended)* | Everyday Windows 10/11 users | Clean installer to `Program Files`, Start Menu shortcut, standard Windows uninstaller, and WinGet manifest ready |
| **`LocalGuard-0.7.0-win-x64-portable.zip`** | USB / no-install preference | Unzip anywhere and double-click `LocalGuard.App.exe` |
| **`checksums.txt` & `bom.json`** | Verification & security audits | SHA-256 checksums and full CycloneDX software bill of materials |

> **Windows SmartScreen Note:** Early community releases (`v0.7.x`) are not yet Authenticode code-signed, so Windows may show an *"Unknown publisher"* warning. You can verify your download against `checksums.txt` (or GitHub Build Provenance) before launching:
> ```powershell
> Get-FileHash .\LocalGuard-Setup-0.7.0-win-x64.exe -Algorithm SHA256
> gh attestation verify .\LocalGuard-Setup-0.7.0-win-x64.exe --repo ShehmirRehman1/LocalGuard
> ```
> Then click **More info → Run anyway**.

### Your First 60 Seconds
1. **Launch LocalGuard** — it runs as a standard user and stays completely offline until you ask it to check updates.
2. **Click `Scan PC` (or press `F5`)** — inspect security posture, duplicate installs, caches, PATH conflicts, storage, and startup items in seconds.
3. **Review and act with confidence** — every action explains *what will change*, *what stays untouched*, *permission & time*, and *how to undo* before anything runs.

---

## Visual Tour

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/updates.png" alt="Updates" />
      <br /><strong>Updates</strong><br />
      <sub>Grouped by where they come from</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/security.png" alt="Security" />
      <br /><strong>Security</strong><br />
      <sub>What is wrong, what is on, and what could be better</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/apps.png" alt="Apps" />
      <br /><strong>Apps</strong><br />
      <sub>One list, whatever installed them</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/storage.png" alt="Storage" />
      <br /><strong>Storage</strong><br />
      <sub>Sizes first, then cleaning</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/question.png" alt="Before every change" />
      <br /><strong>Before every change</strong><br />
      <sub>What changes, what stays, and how to go back</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/search.png" alt="Search (<code>Ctrl+K</code>)" />
      <br /><strong>Search (<code>Ctrl+K</code>)</strong><br />
      <sub>Every page, app and setting</sub>
    </td>
  </tr>
</table>

---

## Key Capabilities

Full list, including what is not yet proven on a real machine: **[docs/FEATURES.md](docs/FEATURES.md)**.

| Section | What It Does |
| :--- | :--- |
| **Home** | A score, what to fix now and what can wait. *Fix All* does what it safely can, after one question. |
| **Updates** | New versions from every package manager, Windows Update and app makers, grouped by where they come from. Choose, wait, skip or go back to the old version. |
| **Security** | Known holes in your apps and in Windows, 33 protection checks with fix and undo, 18 extra protections, and lists of what starts with Windows, or sits in your browsers. |
| **Network** | Blocks known attackers, locks the PC in public networks, shows which program talks to where and cuts it off, closes old doors in the firewall, and checks the Wi-Fi, the router and the devices in your network. |
| **Apps** | Every installed app in one list. Uninstall one or several, find leftovers and copies, and look after developer and AI tools. |
| **Storage** | What fills the drive, cleaning with sizes first, the Recycle Bin, and the biggest files. |
| **This PC** | Drives, battery, crashes, repair of Windows files, PATH, restore points, driver copies, and a list of your apps for a new PC. |
| **Activity** | What changed, what LocalGuard did, every check with its reason, the log, and reports for people, AI and support. |
| **Settings** | Few and plain: privacy, background checks, own updates, and your data. |

---

## Privacy & Security Model

- **Windows First:** Windows 10/11 is the supported platform. macOS and Linux build from source and pass automated tests, but are **experimental** and not verified on real machines.
- **100% On-Device:** All scans, SQLite history, audit logs, and exported reports live exclusively inside `%LOCALAPPDATA%\LocalGuard\` (Windows) or `~/.local/share/LocalGuard/` (macOS/Linux).
- **Zero Accounts · Zero Telemetry:** No sign-in, no analytics, no remote database, and no background phone-home.
- **Least-Privilege Split:** The GUI (`LocalGuard.App`) always runs as a standard user. Elevated maintenance runs strictly through an on-demand helper (`LocalGuard.Broker`) enforcing a typed `BrokerActionId` allowlist over authenticated local named-pipe IPC — never arbitrary shell execution.
- **Reversible & Scrubbed by Default:** User PATH repairs save an automatic restore backup; AI Briefs and diagnostic exports redact usernames, machine names, and local paths by default.
- **Free Personal Edition (Offline-Only Optional Tier Check):** No accounts or license servers exist. `OfflineLicenseService` provides an optional, 100% offline ECDSA P-256 public-key check with zero phone-home; the free `Personal` tier is active by default under GPL-3.0.

See [SECURITY.md](SECURITY.md) for download verification and private vulnerability reporting.

---

## Trust, Verification & Quality Gates

Every commit and release is backed by automated, publicly inspectable gates — see **[docs/TRUST_AND_VERIFICATION.md](docs/TRUST_AND_VERIFICATION.md)** for the full breakdown, network disclosure table, and honest current limitations:

| Gate | Enforced By |
| :--- | :--- |
| **5-Minute Self-Audit Map** | **10** files hold the start of the administrator helper, its gate and all direct HTTP logic, and one folder holds everything the helper can do — exact paths and `git grep` commands in [TRUST_AND_VERIFICATION.md](docs/TRUST_AND_VERIFICATION.md#1-how-to-audit-localguard-in-5-minutes) |
| **Zero-Warning SAST & Linters** | `.NET 10 Analyzers`, `Meziantou.Analyzer`, `SonarAnalyzer.CSharp`, `BannedApiAnalyzers` (`BannedSymbols.txt`), and 21 security error rules in `.editorconfig` |
| **Cross-Platform CI & CodeQL** | GitHub Actions build + hermetic tests on `windows-latest`, `ubuntu-latest`, and `macos-latest`, plus automated **CodeQL** C# analysis (`v4`) |
| **Supply-Chain Integrity** | Strict runtime package allowlist, zero analyzer leakage check, NuGet CVE scan, weekly **Dependabot**, CycloneDX SBOM (`bom.json`), SHA-256 `checksums.txt`, and GitHub Build Provenance attestation |
| **UI & Design-System Guardrails** | `DesignSystemAuditTests` (no loose colours, sizes or raw times in a view), `ContrastTests` (text is readable on its surface), and tests that open the real window without a screen |

---

## Credits & Acknowledgments

LocalGuard is built on exceptional open-source foundations and public security data:

- **UI & Framework:** [Avalonia](https://github.com/AvaloniaUI/Avalonia), [Semi.Avalonia](https://github.com/irihitech/Semi.Avalonia), [Irihi.Ursa](https://github.com/irihitech/Ursa.Avalonia), [Lucide Icons](https://lucide.dev/), [Inter Typeface](https://rsms.me/inter/), and [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet).
- **Advisory Data:** [NVD](https://nvd.nist.gov/) (this product uses NVD data but is not endorsed or certified by the NVD), [CVE Program](https://www.cve.org/), [FIRST EPSS](https://www.first.org/epss/), [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (Public Domain), [LOLDrivers](https://www.loldrivers.io/) (Apache-2.0) and [OSV.dev](https://osv.dev/) (Apache-2.0, opt-in only).
- **Open-Source Inspirations (Concepts Only):** Grateful credit to [Topgrade](https://github.com/topgrade-rs/topgrade), [UniGetUI](https://github.com/Devolutions/UniGetUI), [Ultimate Updater](https://github.com/wbgcoding/UltimateUpdater), [UpdateEverything](https://github.com/briankronberg/UpdateEverything), [mise](https://github.com/jdx/mise), [CC Switch](https://github.com/farion1231/cc-switch), [PowerToys](https://github.com/microsoft/PowerToys), [Harden-Windows-Security](https://github.com/HotCakeX/Harden-Windows-Security), [osquery](https://github.com/osquery/osquery), and [WinUtil](https://github.com/ChrisTitusTech/winutil).

Full package versions and licenses are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

---

## For Developers

### Prerequisites
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Optional: [Inno Setup 6](https://jrsoftware.org/isinfo.php) (only needed to compile the Windows `.exe` installer locally)

### Build, Test & Run

```powershell
# Restore and build Release (warnings are treated as errors)
dotnet restore LocalGuard.sln
dotnet build LocalGuard.sln -c Release --no-restore

# Run hermetic unit, security & design-system tests (cross-platform)
dotnet test LocalGuard.sln -c Release --no-build --filter "Category!=Integration"

# Launch the desktop app
dotnet run --project src/LocalGuard.App/LocalGuard.App.csproj
```

### Package a Self-Contained Windows Release Locally

```powershell
pwsh -NoProfile -File scripts/build-release.ps1 `
  -OutputDir "artifacts/LocalGuard-win-x64" `
  -InstallerOutputDir "artifacts/release-assets" `
  -AppVersion "0.7.0" `
  -SelfContained `
  -BuildInstaller
```

### Solution Architecture

| Project | Role |
| :--- | :--- |
| `src/LocalGuard.Core` | Domain models, deterministic rule engine, cross-manager identity resolver, secret redactor, SQLite store, snapshot diffing, offline ECDSA licensing, HTML/JSON/AI Brief exporters |
| `src/LocalGuard.Platform` | OS discovery & update providers (Windows; macOS and Linux are experimental), universal dev ecosystem adapters, and authenticated Broker client |
| `src/LocalGuard.Broker` | On-demand least-privilege elevated helper enforcing strict allowlists & input validation |
| `src/LocalGuard.App` | Native cross-platform Avalonia UI desktop app (macOS Sequoia-inspired dark theme built on Semi + Ursa + Lucide, MVVM, compiled bindings) |
| `tests/LocalGuard.Tests` | More than 1,000 hermetic CI tests + 1 live-machine smoke test covering core logic, broker security, design-system guardrails, and UX regressions |

### Documentation
- [Trust, Verification & Audit Gates](docs/TRUST_AND_VERIFICATION.md)
- [Honest Records: how logs and reports stay true](docs/HONEST_RECORDS.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design System](docs/DESIGN_SYSTEM.md)
- [Engineering Rules](docs/ENGINEERING_RULES.md)
- [AI Agent Guidelines](AGENTS.md)
- [Third-Party Notices](THIRD-PARTY-NOTICES.md)

---

## License

LocalGuard is open-source software licensed under the **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)**.
Third-party dependency attributions are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
