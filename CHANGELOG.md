# Changelog

All notable changes to LocalGuard are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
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
