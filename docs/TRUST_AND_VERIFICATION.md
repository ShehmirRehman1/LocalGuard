# Trust, Verification & Audit Gates

For a desktop utility that inspects your PC and requests administrator permission for repairs or updates, **trust must be verifiable — not assumed**. This document explains every static analyzer, banned-API rule, automated test gate, supply-chain check, outbound network domain, optional license verifier, and honest limitation in LocalGuard.

---

## 1. How to Audit LocalGuard in 5 Minutes

Whether you are a developer or asking an AI agent to review this repository before running it, start with these five files — they contain **100%** of LocalGuard's elevation and direct outbound HTTP logic:

| File | Responsibility |
| :--- | :--- |
| [`src/LocalGuard.Platform/BrokerClient.cs`](../src/LocalGuard.Platform/BrokerClient.cs) | The **only** file containing `Verb = "runas"` elevation; creates per-session named pipes and authenticates peer PID |
| [`src/LocalGuard.Broker/BrokerExecutor.cs`](../src/LocalGuard.Broker/BrokerExecutor.cs) | Executes strictly typed `BrokerActionId` enum actions with argument validation (never arbitrary shell strings) |
| [`src/LocalGuard.Platform/Adapters/PackageRegistryHttpClient.cs`](../src/LocalGuard.Platform/Adapters/PackageRegistryHttpClient.cs) | Direct public package metadata HTTP client (bounded 8s timeout, 8 MB response cap, user-triggered only) |
| [`src/LocalGuard.Core/Advisories/LocalAdvisoryService.cs`](../src/LocalGuard.Core/Advisories/LocalAdvisoryService.cs) | Optional CISA KEV catalog download & opt-in OSV.dev advisory lookup (zero device identifiers) |
| [`src/LocalGuard.Core/Updates/AppUpdateService.cs`](../src/LocalGuard.Core/Updates/AppUpdateService.cs) | Opt-in GitHub Releases app update checker & SHA-256-verified installer downloader (fail-closed against `checksums.txt`, strict host allowlist, zero telemetry) |

Copy-paste commands to verify claims yourself:

```powershell
# Confirm there is only ONE elevation call site (Verb = "runas")
git grep -n "runas" -- src/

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

Continuous integration ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) compiles Release with **zero warnings** and runs **more than 300 hermetic tests** (`Category!=Integration`) on **`windows-latest`**, **`ubuntu-latest`**, and **`macos-latest`** (plus **`1` live-machine smoke test** tagged `Category=Integration` for local hardware verification):

| Test Suite Layer | What It Verifies |
| :--- | :--- |
| **Broker & IPC Security** | Strict `BrokerActionId` allowlist, pipe-name regex validation (`LocalGuard.Broker.<32hex>` / macOS `lgb.<16hex>`), path traversal & symlink/reparse-point blocking, authenticated named-pipe handshake, rogue-PID rejection, single-UAC batching, exact Windows Update targeting by GUID, and `winget.exe` resolution limited to `Program Files\WindowsApps` |
| **Core Security & Logic** | `SecretRedactor` (tokens, private keys, credentials), SQLite schema migrations, `VersionStabilityFilter`, offline ECDSA P-256 signature verification, CSV/HTML XSS neutralization, and snapshot diffing |
| **Update Trust** | Restore point and low-disk checks on every update path, installed-version verification, cancel-safe history, and failed checks never shown as "up to date" |
| **Platform & Adapters** | Safe cache cleanup (max-age & symlink blocking), `PathRepairService` safety (preserving env vars, UNC, and unmounted drives), and strict argument validation across all 32 package manager adapters |
| **UI Security & Fail-Closed Confirmation** | `MainViewModel.ConfirmActionAsync` fails closed when unavailable, read-only action allowlist, atomic busy-gate locking, and command-injection blocking in manifest recovery |
| **Design-System Guardrails (`DesignSystemAuditTests`)** | Enforces zero hardcoded `#hex` colors in Views, zero scattered `Color.Parse` outside `ThemeBrushCache`, zero raw UTC timestamps or `ms` durations, and zero duplicated global chrome triggers |
| **UX Regression Suite (`UxRedesignRegressionTests`)** | Verifies honest pre-scan/offline states, `BrokerErrorTranslator` status classification & path stripping, reactive cache totals, selective update checkboxes, cross-tab pinning, and single-batch cleanup |
| **Live Machine Smoke Test (`Category=Integration`)** | Isolated from CI runners; executed locally to confirm full end-to-end offline discovery on real hardware |

### Live UI & Geometry Verification
The Windows desktop build was verified via an automated DPI-aware screenshot and UIAutomation geometry sweep at **`1360×860`** and **`980×660`**:
- **0 px horizontal header jump** across all 9 sections (`DistinctTitleXCount = 1`).
- **0 overlapping sibling buttons** across all 19 audited views.
- All README showcase screenshots are generated strictly from **100% synthetic in-memory data** (`LOCALGUARD_DEMO_SNAPSHOT=1` → `MainViewModel.LoadSyntheticDemoSnapshot()`), never from any personal computer.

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
   gh attestation verify .\LocalGuard-Setup-0.7.0-win-x64.exe --repo ShehmirRehman1/LocalGuard
   ```

---

## 5. Exact Network & Privacy Disclosure

LocalGuard operates **offline by default**. It makes **zero** background telemetry calls, has no user accounts, and sends no device identifiers. Outbound HTTPS calls occur **only** when explicitly initiated by the user.

### Direct HTTPS Endpoints in Source Code (`src/`)

| Domain | Source File | Trigger & Data Sent |
| :--- | :--- | :--- |
| `www.cisa.gov` | `LocalAdvisoryService.cs` | User-triggered CISA KEV catalog refresh — anonymous HTTPS GET (no device info) |
| `api.osv.dev` | `LocalAdvisoryService.cs` | Opt-in OSV.dev advisory lookup — package name + version only (zero machine/user IDs) |
| `pypi.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public package metadata GET (`User-Agent: LocalGuard/0.7.0`, 8s timeout, 8 MB cap) |
| `crates.io` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public crate metadata GET |
| `api.nuget.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public NuGet version index GET |
| `registry.npmjs.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public npm package metadata GET |
| `www.powershellgallery.com` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public PSGallery OData v2 GET |
| `marketplace.visualstudio.com` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public VS Code extension metadata POST |
| `proxy.golang.org` | `PackageRegistryHttpClient.cs` | User-triggered online update check — public Go module `@latest` GET |
| `api.github.com` | `AppUpdateService.cs` | Opt-in *Check for Updates* (or opt-in Online Scan toggle) — public GitHub Releases metadata GET (zero device/user identifiers, 8s timeout, 2 MB cap) |
| `github.com` / `objects.githubusercontent.com` / `release-assets.githubusercontent.com` | `AppUpdateService.cs` | Explicit user click on *Download & Install* only — downloads `checksums.txt` + `LocalGuard-Setup-X.Y.Z-win-x64.exe`, strictly verified with SHA-256 after download and again, with the file locked, right before launch |

In addition:
- **Local Package Managers / OS Updates:** Running *Check for Updates* or *Update Selected* invokes locally installed tools (`winget`, `choco`, `npm`, `pip`, Windows Update, etc.), which contact their own official repositories.
- **Browser Release-Notes Links:** `VersionStabilityFilter.cs` constructs official package info URLs (`winget.run`, `community.chocolatey.org`, `npmjs.com`, `pypi.org`, `crates.io`, `nuget.org`, `powershellgallery.com`, `marketplace.visualstudio.com`, `formulae.brew.sh`, `rubygems.org`, `packagist.org`). These URLs are **never fetched by LocalGuard** — they open only in your default browser if you explicitly click *Release Notes*.

All inventory snapshots, audit trails, SQLite history, and exported reports remain strictly on-device (`%LOCALAPPDATA%\LocalGuard\` on Windows, `~/.local/share/LocalGuard/` on macOS/Linux). All exports (AI Brief, HTML, JSON, CSV, Markdown, text, PDF, support bundle) scrub usernames in paths, the device name, and local IP addresses by default. The software manifest contains package names and versions only.

---

## 6. About `OfflineLicenseService` (Offline-Only Optional Tier Check)

Reviewers inspecting [`src/LocalGuard.Core/Licensing/OfflineLicenseService.cs`](../src/LocalGuard.Core/Licensing/OfflineLicenseService.cs) will see a `LicenseTier` enum (`Personal`, `Pro`, `Team`) and an embedded Base64 key (`DefaultPublicKeySpkiBase64`). Here is exactly what it is:

- **Free & Unrestricted by Default:** The `Personal` edition is active out of the box with **zero** feature locks, **zero** accounts, and **zero** sign-in prompts under the **GPL-3.0** license.
- **100% Offline Public-Key Verification:** It checks optional `LG1.<payload>.<signature>` keys locally using an **ECDSA P-256 public verification key only** (no private signing key ships with the client).
- **Zero Phone-Home:** It makes **zero** network calls and performs no license server activation or heartbeat.

---

## 7. Honest Current Limitations

Transparency includes stating what is **not** yet complete:

- **Public Beta (`v0.7.0`):** LocalGuard is marked as a **Pre-release / Public Beta** while gathering real-world feedback across diverse PC configurations.
- **Code Signing:** Early community releases (`v0.7.x`) are not yet Authenticode code-signed, so Windows SmartScreen may display an *"Unknown publisher"* warning. Always verify downloads with `checksums.txt` or `gh attestation verify` first.
- **Interactive UAC End-to-End Automation:** Automated tests verify broker allowlists, named-pipe auth, and fail-closed confirmation paths, while live Windows UAC click-through prompts require manual human approval.
- **macOS and Linux are experimental:** Windows 11 received full live screenshot and UIAutomation verification. macOS and Linux are continuously compiled and tested in GitHub Actions CI (`macos-latest`, `ubuntu-latest`) for core/provider/hermetic correctness, though native macOS/Linux desktop installers and pixel audits are not yet packaged.
