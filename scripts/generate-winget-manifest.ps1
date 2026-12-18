<#
.SYNOPSIS
    Generates Microsoft WinGet 1.9.0 multi-file package manifests for LocalGuard.
    Ready for submission to microsoft/winget-pkgs once the GitHub release URL is public.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$InstallerUrl,

    [Parameter(Mandatory = $true)]
    [string]$InstallerSha256,

    [string]$OutputDir = "artifacts/winget-manifests",
    [string]$PackageIdentifier = "ShehmirRehman1.LocalGuard"
)

$ErrorActionPreference = "Stop"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid Version '$Version'. Expected semantic version X.Y.Z."
}
if ($InstallerSha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw "Invalid InstallerSha256 '$InstallerSha256'. Expected 64-character hex SHA-256 digest."
}
if ($InstallerUrl -notmatch '^https://') {
    throw "Invalid InstallerUrl '$InstallerUrl'. Must use HTTPS."
}

$shaUpper = $InstallerSha256.ToUpperInvariant()
$manifestDir = Join-Path $OutputDir $Version
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null

$versionManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.9.0.schema.json
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.9.0
"@

$installerManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.9.0.schema.json
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
InstallerLocale: en-US
Platform:
  - Windows.Desktop
MinimumOSVersion: 10.0.17763.0
InstallerType: inno
Scope: machine
UpgradeBehavior: install
InstallerSwitches:
  Silent: /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
  SilentWithProgress: /SILENT /SUPPRESSMSGBOXES /NORESTART
AppsAndFeaturesEntries:
  - DisplayName: LocalGuard
    Publisher: LocalGuard
    DisplayVersion: $Version
    ProductCode: '{9B6B4F8E-6C8A-4D1F-A82E-1B7D8F41C902}_is1'
Installers:
  - Architecture: x64
    InstallerUrl: $InstallerUrl
    InstallerSha256: $shaUpper
ManifestType: installer
ManifestVersion: 1.9.0
"@

$localeManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.9.0.schema.json
PackageIdentifier: $PackageIdentifier
PackageVersion: $Version
PackageLocale: en-US
Publisher: ShehmirRehman1
PublisherUrl: https://github.com/ShehmirRehman1/LocalGuard
PublisherSupportUrl: https://github.com/ShehmirRehman1/LocalGuard/issues
PackageName: LocalGuard
PackageUrl: https://github.com/ShehmirRehman1/LocalGuard
License: GPL-3.0
LicenseUrl: https://github.com/ShehmirRehman1/LocalGuard/blob/main/LICENSE
Copyright: Copyright (c) LocalGuard Contributors
ShortDescription: Privacy-first Windows maintenance & safe patching. Restore points, package-overlap detection, and redacted AI-ready briefs. Zero telemetry.
Description: >-
  LocalGuard is a privacy-first, 100% local Windows desktop utility for safe
  maintenance, patching, security posture checks, cross-manager duplicate
  detection, cache cleanup, PATH repair, restore points, and redacted AI-ready
  diagnostic briefs. Zero accounts and zero telemetry.
Moniker: localguard
Tags:
  - maintenance
  - package-manager
  - patching
  - privacy
  - restore-point
  - security
  - system-monitor
  - updates
  - windows
ReleaseNotesUrl: https://github.com/ShehmirRehman1/LocalGuard/releases/tag/v$Version
ManifestType: defaultLocale
ManifestVersion: 1.9.0
"@

$versionPath = Join-Path $manifestDir "$PackageIdentifier.yaml"
$installerPath = Join-Path $manifestDir "$PackageIdentifier.installer.yaml"
$localePath = Join-Path $manifestDir "$PackageIdentifier.locale.en-US.yaml"

Set-Content -Path $versionPath -Value ($versionManifest.TrimEnd() + "`n") -Encoding UTF8
Set-Content -Path $installerPath -Value ($installerManifest.TrimEnd() + "`n") -Encoding UTF8
Set-Content -Path $localePath -Value ($localeManifest.TrimEnd() + "`n") -Encoding UTF8

Write-Host "Generated WinGet 1.9.0 manifests in $manifestDir"
