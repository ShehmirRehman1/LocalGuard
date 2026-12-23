# LocalGuard Engineering Rules

These rules exist so both human maintainers and AI coding agents can safely extend, debug, and upgrade LocalGuard for years without accumulating brittle spaghetti code.

---

## 1. Strict Layer Boundaries

```text
LocalGuard.App       (UI & ViewModels — depends on Core + Platform; NEVER runs elevated)
        |
        v
LocalGuard.Platform  (OS Providers, Adapters, Pipeline — depends on Core; NEVER references App)
        |
        v
LocalGuard.Core      (Pure domain models, rules, logging, SQLite, reports — ZERO Platform/UI dependencies)

LocalGuard.Broker    (Standalone elevated worker — depends ONLY on Core; validates allowlists fail-closed)
```

- **Never** add UI or OS-specific WMI/Registry dependencies into `LocalGuard.Core`.
- **Never** allow `LocalGuard.Broker` to execute arbitrary shell strings or unvalidated target IDs/versions.

## 2. One Adapter = One File + Unit Tests

- Every package ecosystem (`WinGet`, `Chocolatey`, `Scoop`, `npm`, `pnpm`, `Bun`, `Deno`, `pipx`, `uv`, `Cargo`, `Rustup`, `dotnet-tool`, `PowerShellModule`, `WSL`, `WindowsUpdate`, `Homebrew`, `apt`, `Flatpak`, `VSCode`, `gh`) MUST live in a single self-contained `IPackageManagerAdapter` class under `src/LocalGuard.Platform/Adapters/`.
- Do **not** scatter per-manager `switch` statements across orchestrators, updaters, or ViewModels. Register new adapters once in `PackageAdapterRegistry`.

## 3. Zero Silent Catches in Adapters & Probes

- Bare `catch { }` blocks hide real failures when users file bug reports.
- Every caught exception in an adapter or OS provider MUST either return a typed `HealthStatus.Unknown` / `AdapterHealthRecord` error or log through `ILocalGuardLogger.Warn` / `Error` (with secrets redacted via `SecretRedactor`).
- When nothing is lost by not logging, say why in a `// Quiet: ...` comment. `HonestRecordsTests` fails on every other silent catch.
- A new scan value, rule or check must be added to `ScanCheckCatalog`. Read values inside `Checks.Run`, and leave what could not be read `null`. See [HONEST_RECORDS.md](HONEST_RECORDS.md).
- Create HTTP clients only with `RecordedHttp.CreateClient`.

## 4. File Size & ViewModel Discipline

- Keep files focused and small (aim under ~350 lines). Split large models by domain (`Models/OsAndHardwareModels.cs`, `SecurityModels.cs`, etc.).
- Keep `MainViewModel` strictly as a thin Shell coordinator; each screen owns its own focused `*ViewModel`.

## 5. Central Package & Build Management

- All NuGet package versions live exclusively in `Directory.Packages.props`.
- All shared compiler, analyzer, and deterministic build settings live in `Directory.Build.props`.
- Third-party runtime NuGet dependencies must use permissive licenses (MIT / Apache-2.0) tracked in `THIRD-PARTY-NOTICES.md`.

## 6. One SQLite Schema

- `DatabaseSchema` holds the only table layout. LocalGuard is a prototype, so change the tables in place and raise `Version`. Do not add migration steps or import paths for old formats.
- A database file with another version, or a damaged one, is deleted and a new one is created. No `.bak` copies are kept.

---

## 7. Nothing Hidden

What is collected or built has to reach a screen. `NothingHiddenTests` reads the built programs and fails when:

- a value of a scan is not read by any screen or turned into a finding,
- an admin action cannot be started from the app,
- a public member is never used.

Show it or delete it. If neither is right, add it to the list in the test with the reason. An entry that is no longer needed fails too.

An empty list says "none found" only when its check finished. Use `Details.Empty` with the name of the scan value.
