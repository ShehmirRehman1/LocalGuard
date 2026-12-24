# Security Policy

LocalGuard is built around a **100% local, zero-telemetry, least-privilege** architecture. Security and user trust are core product invariants, not add-ons.

## Security Architecture

- **Standard-user GUI:** `LocalGuard.App` never requests administrator elevation and never executes arbitrary shell commands from the UI layer.
- **Typed Elevated Helper (`LocalGuard.Broker`):** Privileged actions (such as SFC/DISM repairs, Defender updates, Windows Update installation, and package manager upgrades) run exclusively through an on-demand elevated broker enforcing a strict `BrokerActionId` allowlist and argument validation.
- **Authenticated Local IPC:** Batch operations communicate over a short-lived local named pipe protected by per-session tokens and parent-PID verification.
- **Zero Telemetry & No Accounts:** LocalGuard has no cloud backend, no sign-in flow, no analytics, and zero background data collection.
- **Privacy Scrubbing:** AI Briefs and exported diagnostic reports redact usernames, machine names, and local paths by default.

## Verifying Downloads

Every public release published on [GitHub Releases](https://github.com/ShehmirRehman1/LocalGuard/releases) ships with:

1. **SHA-256 Checksums (`checksums.txt`):** Verify any downloaded installer or portable archive on Windows PowerShell:
   ```powershell
   Get-FileHash .\LocalGuard-Setup-0.7.0-win-x64.exe -Algorithm SHA256
   ```
   Compare the output hash against `checksums.txt`.
2. **CycloneDX SBOM (`bom.json`):** Full machine-readable software bill of materials listing all runtime dependencies.
3. **GitHub Build Provenance Attestation:** Cryptographically verifies that the release artifact was built directly from this repository by GitHub Actions:
   ```powershell
   gh attestation verify .\LocalGuard-Setup-0.7.0-win-x64.exe --repo ShehmirRehman1/LocalGuard
   ```

> **Note on Code Signing:** Early community releases (`v0.7.x`) are not yet Authenticode code-signed, so Windows SmartScreen may show an *"Unknown publisher"* warning. Always verify downloads against `checksums.txt` or GitHub Build Provenance before running.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.7.x` | Yes |
| `< 0.7.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately via **GitHub Security Advisories**:
1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability**.
3. Include steps to reproduce, the affected LocalGuard version, and potential impact.

We aim to acknowledge reports within **48 hours** and provide a remediation timeline after triage.
