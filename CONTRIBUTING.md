# Contributing to LocalGuard

Thank you for helping improve LocalGuard! Whether you are reporting a UX flaw, improving plain-English copy, adding a package manager adapter, or fixing a security bug, this guide will get you up and running quickly.

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Windows 10/11 (recommended for testing live desktop providers & Windows UI), macOS, or Linux (CI builds and runs hermetic tests on all three).

## Quick Start

```powershell
# 1. Fork and clone
git clone https://github.com/ShehmirRehman1/LocalGuard.git
cd LocalGuard

# 2. Restore and build (warnings are treated as errors)
dotnet restore LocalGuard.sln
dotnet build LocalGuard.sln -c Release --no-restore

# 3. Run hermetic unit, security & design-system tests
dotnet test LocalGuard.sln -c Release --no-build --filter "Category!=Integration"

# 4. Run the desktop app
dotnet run --project src/LocalGuard.App/LocalGuard.App.csproj
```

## Architecture & Engineering Rules

Please read [docs/ENGINEERING_RULES.md](docs/ENGINEERING_RULES.md) and [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md) before making substantial changes. The key invariants are:

- **Strict Layer Boundaries:** `LocalGuard.Core` has zero UI/OS dependencies; `LocalGuard.Platform` implements OS providers and package adapters; `LocalGuard.Broker` handles elevated allowlisted actions; `LocalGuard.App` owns Avalonia UI/MVVM only.
- **Zero Warnings Enforced:** Analyzers (`Meziantou`, `SonarAnalyzer`, `BannedApiAnalyzers`) run on every build with `TreatWarningsAsErrors=true`.
- **Design-System Guardrails:** All colors, typography, radii, and button sizing must come from `src/LocalGuard.App/Themes/`. `DesignSystemAuditTests` fails the build on hardcoded `#hex` values, raw UTC timestamps, raw `ms` durations, or duplicated global chrome.
- **Least Privilege & Confirmation:** Any mutating system or package action must route through an allowlisted `BrokerActionId` and present clear plain-English confirmation before running.
- **Privacy First:** Never introduce telemetry, accounts, remote endpoints, or silent data uploads.

## Pull Request Checklist

- [ ] Solution builds cleanly with **0 warnings / 0 errors**.
- [ ] All hermetic tests pass (`dotnet test --filter "Category!=Integration"`).
- [ ] UI changes follow `Themes/Tokens.axaml` and work cleanly at both `1440×900` and the smallest size, `1100×680`.
- [ ] Screenshots attached for visible UI changes (scrubbed of personal paths/usernames).
- [ ] Plain-English user-facing copy — avoid raw developer jargon or internal identifiers.

## License

By contributing to LocalGuard, you agree that your contributions will be licensed under the **GNU General Public License v3.0 (GPL-3.0)**.
