<div align="center">

<img src="src/LocalGuard.App/Assets/LocalGuard.png" alt="" width="96" />

# LocalGuard

**Keeps your Windows PC updated, safe and clean. One calm app that says in plain words what it does.**

No account · No ads · No tracking · Free and open source

### [⬇ Download for Windows](https://github.com/ShehmirRehman1/LocalGuard/releases/latest)

Windows 10 and 11, 64-bit

<br />

<img src="docs/assets/screenshots/home.png" alt="The Home page: a score, what to fix now and what can wait" width="900" />

</div>

---

## What it does for you

| | |
| :--- | :--- |
| **Updates everything** | Apps, Windows, drivers and developer tools, from 26 sources in one list. If an app no longer starts after its update, the old version comes back. |
| **Finds security holes** | Compares your apps, Windows and drivers with public lists of known holes, on your PC. What attackers already use comes first. |
| **Guards the network** | Blocks known attackers, locks the PC in public Wi-Fi, shows which program talks to where, and closes old doors in the firewall. |
| **Turns on protection** | 33 checks and 18 extra protections, each with one button and a way back. |
| **Uninstalls and cleans** | Removes several apps in one go, finds what they left behind, and shows sizes before it cleans. |
| **Looks after the PC** | Drives, battery, crashes, damaged Windows files, restore points, and a list of your apps for a new PC. |

Every change asks first. The question says what changes, what stays, and how to go back.

**[Every feature, and how well each is tested](docs/FEATURES.md)**

## Get started

1. **[Download](https://github.com/ShehmirRehman1/LocalGuard/releases/latest)** the file that starts with `LocalGuard-Setup` and open it.
2. Windows may say *Windows protected your PC*. Click **More info**, then **Run anyway**. It says this because LocalGuard is not signed with a paid certificate yet. [How to check the download](SECURITY.md#verifying-downloads)
3. In LocalGuard, click **Scan PC**. It only looks and changes nothing.
4. Home shows what to fix now. *Fix All* does what is safe, after one question.

There is also a version that runs without installing: the file that ends with `portable.zip`.

## Take a look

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
      <img src="docs/assets/screenshots/network.png" alt="Network" />
      <br /><strong>Network</strong><br />
      <sub>What is blocked, and who else is in your Wi-Fi</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/apps.png" alt="Apps" />
      <br /><strong>Apps</strong><br />
      <sub>One list, whatever installed them</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/storage.png" alt="Storage" />
      <br /><strong>Storage</strong><br />
      <sub>Sizes first, then cleaning</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/pc.png" alt="This PC" />
      <br /><strong>This PC</strong><br />
      <sub>Health, and ways to go back</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/question.png" alt="Before every change" />
      <br /><strong>Before every change</strong><br />
      <sub>What changes, what stays, and how to go back</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/search.png" alt="Search" />
      <br /><strong>Search</strong><br />
      <sub>Ctrl+K finds every page, app and setting</sub>
    </td>
  </tr>
</table>

---

## Private and safe

- **Everything stays on your PC.** Scans, history and reports are never uploaded.
- **It goes online only when you ask,** or when you turn on background checks. [Every server it can contact](docs/TRUST_AND_VERIFICATION.md#5-exact-network--privacy-disclosure)
- **The window never runs as administrator.** A small separate helper does only what is on a fixed list, after Windows asked you.
- **Honest.** What could not be checked is shown as unknown, never as fine. [How reports stay true](docs/HONEST_RECORDS.md)
- **Reports hide your name,** the name of the PC and your folders, unless you change that.

Windows is the supported system. macOS and Linux can be built from source and are experimental. Found a security problem? See [SECURITY.md](SECURITY.md).

---

## For people who check before they trust

<p>
  <a href="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/ci.yml"><img src="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/codeql.yml"><img src="https://github.com/ShehmirRehman1/LocalGuard/actions/workflows/codeql.yml/badge.svg" alt="CodeQL Security Analysis" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-30D158" alt="License: GPL-3.0" /></a>
</p>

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
  -AppVersion "1.0.0" `
  -SelfContained `
  -BuildInstaller
```

### Solution Architecture

| Project | Role |
| :--- | :--- |
| `src/LocalGuard.Core` | Domain models, deterministic rule engine, cross-manager identity resolver, secret redactor, SQLite store, snapshot diffing, offline ECDSA licensing, HTML/JSON/AI Brief exporters |
| `src/LocalGuard.Platform` | OS discovery & update providers (Windows; macOS and Linux are experimental), universal dev ecosystem adapters, and authenticated Broker client |
| `src/LocalGuard.Broker` | On-demand least-privilege elevated helper enforcing strict allowlists & input validation |
| `src/LocalGuard.App` | Native cross-platform Avalonia UI desktop app (always dark, built on Semi + Ursa + Lucide, MVVM, compiled bindings) |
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
