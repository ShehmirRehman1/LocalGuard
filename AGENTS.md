# LocalGuard — AI Agent Guidelines

Guidance for AI coding agents and contributors working in this repository. Keep changes minimal, transparent, verifiable, and safe for everyday Windows users.

## Product Philosophy & Moat

- **Positioning:** Privacy-first Windows maintenance & safe patching. Restore points, package-overlap detection, and redacted AI-ready briefs. Zero telemetry.
- **GUI-first UX:** Never ask everyday users to memorize CLI `--` flags. Any user-facing capability exposed via CLI (`--only`, `--cleanup`, `--online`, `--notify`, etc.) should be surfaced through plain-English GUI buttons, toggles, or presets.

## Authoritative Docs to Read First

- [`docs/ENGINEERING_RULES.md`](docs/ENGINEERING_RULES.md) — layer boundaries, adapter rules, migrations, file-size discipline
- [`docs/DESIGN_SYSTEM.md`](docs/DESIGN_SYSTEM.md) — macOS Sequoia Dark tokens, typography, control styles
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — solution layout and IPC flow
- [`docs/TRUST_AND_VERIFICATION.md`](docs/TRUST_AND_VERIFICATION.md) — self-audit map, enforced analyzers, outbound network disclosure

## Architecture & Security Guardrails

- **Strict layer boundaries:**
  - `LocalGuard.App` -> `Platform` + `Core` (GUI **never** runs elevated)
  - `LocalGuard.Platform` -> `Core` only (never references `App`)
  - `LocalGuard.Core` -> zero Platform/UI dependencies
  - `LocalGuard.Broker` -> `Core` only (standalone elevated worker)
- **5 security-critical files** — inspect carefully before modifying:
  1. `src/LocalGuard.Broker/BrokerExecutor.cs`
  2. `src/LocalGuard.Broker/BrokerProgramHelpers.cs`
  3. `src/LocalGuard.Platform/BrokerClient.cs`
  4. `src/LocalGuard.Core/Advisories/LocalAdvisoryService.cs`
  5. `src/LocalGuard.Core/Updates/AppUpdateService.cs`
- Never execute arbitrary shell strings, never bypass the typed `BrokerActionId` allowlist, and never add undocumented outbound network endpoints.
- **Zero silent `catch { }` blocks:** log through `ILocalGuardLogger` (redacted via `SecretRedactor`) or return a typed `HealthStatus.Unknown` / error record.
- **One adapter = one file + tests:** register new package managers once in `PackageAdapterRegistry` under `src/LocalGuard.Platform/Adapters/`.
- **SQLite migrations:** forward-only and idempotent via `SchemaMigrator`; never `DROP TABLE` user history.
- **Central dependencies:** manage NuGet versions only in `Directory.Packages.props`; keep analyzer/test packages marked `PrivateAssets="all"` in `Directory.Build.props`.

## UI & Design-System Guardrails

- Use shared tokens and styles from `src/LocalGuard.App/Themes/Tokens.axaml` and `Controls.axaml`.
- Zero hardcoded `#hex` colors in Views, zero raw ISO timestamps in user-facing UI, and zero duplicate chrome/action bars.
- Every destructive or elevated action must explain what changes, what stays untouched, permission/duration, and undo options before running.
- Keep `DesignSystemAuditTests` green.

## Repository Hygiene & Privacy

- Never commit real hostnames, usernames, local paths, hardware serials, API keys, test screenshots, logs, or internal planning/audit scratch files.
- Keep screenshot fixture data (`LoadSyntheticDemoSnapshot` / `LOCALGUARD_DEMO_SNAPSHOT`) strictly wrapped in `#if DEBUG` so it is compiled out of Release binaries and installers.
- Use 100% synthetic placeholder data in public docs, tests, and showcase screenshots.

## Required Verification Before Pushing

Warnings are treated as errors. Verify all three commands pass cleanly:

```powershell
dotnet build LocalGuard.sln -c Release
dotnet build LocalGuard.sln -c Debug
dotnet test LocalGuard.sln -c Release --no-build --filter "Category!=Integration"
```

Keep commits scoped, honest, and clean. Update `docs/TRUST_AND_VERIFICATION.md` if security boundaries, analyzers, or outbound domains change.
