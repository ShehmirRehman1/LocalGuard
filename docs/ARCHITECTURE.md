# LocalGuard Architecture

## 1. Security Boundary & Privilege Separation

```text
+-------------------------------------------------------+
| LocalGuard.App (Avalonia GUI - Standard User)         |
|  - Never runs permanently elevated                    |
|  - Read-only discovery, diagnostics, reports, diffs   |
+---------------------------+---------------------------+
                            | Typed JSON Request (BrokerActionId + TargetId)
                            v
+-------------------------------------------------------+
| LocalGuard.Broker (On-Demand Elevated Helper)         |
|  - Invoked only on explicit user approval (UAC/pkexec)|
|  - Validates action against fixed BrokerActionId enum |
|  - Validates TargetId against strict regex allowlist  |
|  - Never executes arbitrary shell command strings     |
|  - Redacts stdout/stderr before persisting AuditRecord|
+-------------------------------------------------------+
```

## 2. Cross-Platform Provider Model

`PlatformServiceFactory` selects OS-specific implementations at runtime via `OperatingSystem.IsWindows()`, `OperatingSystem.IsMacOS()`, and `OperatingSystem.IsLinux()`:

- **Windows**: Registry, user-mode WMI/CIM (`MSFT_PhysicalDisk`, `MSFT_StorageReliabilityCounter`, `MSFT_MpComputerStatus`, `Win32_ReliabilityRecords` — zero kernel drivers like `WinRing0`), WinGet, Chocolatey, Scoop, Windows Update Agent COM.
- **macOS**: `sw_vers`, `sysctl`, `system_profiler`, `fdesetup`, `csrutil`, `spctl`, `socketfilterfw`, Homebrew, `softwareupdate`.
- **Linux**: `/etc/os-release`, `/proc/*`, `lsblk`, `/sys/class/power_supply`, `ufw`/`firewall-cmd`, `dpkg`/`rpm`/`pacman`, `flatpak`, `snap`.
- **Universal**: `npm`, `pnpm`, `bun`, `pipx`, `uv`, `cargo`, `dotnet`, PowerShell modules, PATH diagnostics, running lock detection, and cache sizing.

## 3. Authenticated Local IPC & Batch Execution

- Batch maintenance operations communicate over a short-lived local named pipe protected by per-session tokens and parent-PID verification.
- On macOS, pipe names use the compact `lgb.<16hex>` format to stay safely within the 104-character Unix domain socket path limit.
- Consolidated maintenance workflows run inside a single elevated session so users approve one permission prompt instead of many.

## 4. Packaging & Verification

| Platform | Output | Verification |
| :--- | :--- | :--- |
| Windows (`win-x64`) | Self-contained Inno Setup installer (`.exe`) + portable archive (`.zip`) | SHA-256 `checksums.txt`, CycloneDX SBOM (`bom.json`), GitHub Build Provenance attestation |
| macOS / Linux | Cross-platform `.NET 10` source build verified in CI (`macos-latest`, `ubuntu-latest`) | Hermetic unit, security, and design-system test suites |
