<div align="center">

# LocalGuard

**Privacy-first Windows maintenance & safe patching. Restore points, package-overlap detection, and redacted AI-ready briefs. Zero telemetry.**

A calm, macOS-inspired dark desktop app built for both everyday users and developers who want full visibility and safe control over their Windows PC without bloatware, subscriptions, or cloud tracking.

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

<img src="docs/assets/screenshots/home.png" alt="LocalGuard Home Dashboard" width="900" />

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
2. **Click `Scan This PC` (or press `F5`)** — inspect security posture, duplicate installs, caches, PATH conflicts, storage, and startup items in seconds.
3. **Review and act with confidence** — every action explains *what will change*, *what stays untouched*, *permission & time*, and *how to undo* before anything runs.

---

## Visual Tour

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/security.png" alt="Security Posture" />
      <br /><strong>Security Posture & Threat Review</strong><br />
      <sub>Plain-English controls, vulnerability checks, ASR rules & startup audit</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/duplicates.png" alt="Duplicate Software Detection" />
      <br /><strong>Cross-Manager Duplicate Resolver</strong><br />
      <sub>Spot conflicting installs across WinGet, Chocolatey, npm & more with <em>Keep (newest)</em></sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/system-repair.png" alt="System Repair" />
      <br /><strong>Guided System Repair</strong><br />
      <sub>SFC, DISM & TRIM organized clearly with duration estimates and Admin badges</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/hardware.png" alt="Hardware & Storage" />
      <br /><strong>Hardware, Storage & Drivers</strong><br />
      <sub>CPU load, memory usage, drive capacity bars, thermals & driver backups</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/confirm-dialog.png" alt="Structured Confirmation Dialog" />
      <br /><strong>Transparent Confirmation Dialogs</strong><br />
      <sub>Know what changes, what stays untouched & undo options before approving UAC</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/command-palette.png" alt="Command Palette" />
      <br /><strong>Keyboard Command Palette (<code>Ctrl+K</code>)</strong><br />
      <sub>Jump anywhere or trigger quick local checks instantly without leaving the keyboard</sub>
    </td>
  </tr>
</table>

---

## Key Capabilities

Full list, including what is not yet proven on a real machine: **[docs/FEATURES.md](docs/FEATURES.md)**.

| Section | What It Does |
| :--- | :--- |
| **Home** | Honest health overview, pending restart alerts, live KPI strip, and actionable issue inspector that jumps straight to the fix. |
| **Updates** | Offline-by-default update checks across installed managers, selective checkboxes (`Update Selected (N)`), cancellable batch updates, Dry-Run Pipeline, and unified **Rules** (skipped, pinned & excluded). |
| **Security** | Windows Defender, Firewall, SmartScreen, BitLocker, UAC & Core Isolation checks with inline `Check with Admin` on unknown items, local vulnerability matching, Exploit Protection / ASR rules, and searchable Startup / Services / Tasks / Listening Ports. |
| **Applications** | Unified inventory with click-to-inspect details, active-first package manager health, duplicate installation detection, and **WSL & AI** CLI/workspace monitoring. |
| **Hardware** | CPU load, RAM breakdown, drive capacity bars, optional elevated SMART & thermal probe, connected-first network adapters, driver backups, and reliability events. |
| **Cleanup & Repair** | Reactive **Cache Cleanup** with live MB totals and optional single-UAC Windows Temp/DISM cleanup, safe **User PATH** cleanup with automatic backup & restore, and **System Repair** (SFC, DISM, TRIM) with live status/output. |
| **Recovery** | Windows System Restore points, scheduled background tasks (clearly separated from in-app tray refresh), setup lists that install your apps on a new PC, and rollback history. |
| **Activity** | Changes since last scan, local audit trail, clickable scan history snapshots with comparison, and canonical **Copy AI Brief** / HTML / JSON exports (privacy-scrubbed by default). |
| **Settings** | Default update policy, scan retention, tray behavior, privacy scrubbing toggle, technical-details default, update exclusions picker, opt-in **About & App Updates** (with SHA-256 verification), and local data folder access. |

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
| **5-Minute Self-Audit Map** | **8** files hold the start of the administrator helper and all direct HTTP logic, and one folder holds everything the helper can do — exact paths and `git grep` commands in [TRUST_AND_VERIFICATION.md](docs/TRUST_AND_VERIFICATION.md#1-how-to-audit-localguard-in-5-minutes) |
| **Zero-Warning SAST & Linters** | `.NET 10 Analyzers`, `Meziantou.Analyzer`, `SonarAnalyzer.CSharp`, `BannedApiAnalyzers` (`BannedSymbols.txt`), and 21 security error rules in `.editorconfig` |
| **Cross-Platform CI & CodeQL** | GitHub Actions build + hermetic tests on `windows-latest`, `ubuntu-latest`, and `macos-latest`, plus automated **CodeQL** C# analysis (`v4`) |
| **Supply-Chain Integrity** | Strict runtime package allowlist, zero analyzer leakage check, NuGet CVE scan, weekly **Dependabot**, CycloneDX SBOM (`bom.json`), SHA-256 `checksums.txt`, and GitHub Build Provenance attestation |
| **UI & Design-System Guardrails** | `DesignSystemAuditTests` (zero hardcoded `#hex` / raw timestamps / duplicate chrome) and DPI-aware live layout checks (`1360×860` & `980×660`) |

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
