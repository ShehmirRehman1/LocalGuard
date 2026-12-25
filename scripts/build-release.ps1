<#
.SYNOPSIS
    Publishes LocalGuard Release binaries, audits runtime dependencies & analyzer leakage,
    writes SHA-256 checksums, and optionally compiles the Inno Setup installer.
#>
param(
    [string]$OutputDir = "artifacts/LocalGuard-release",
    [string]$InstallerOutputDir = "artifacts/installer",
    [string]$AppVersion,
    [switch]$SelfContained,
    [switch]$BuildInstaller
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $AppVersion) {
    $AppVersion = ([xml](Get-Content -Raw (Join-Path $repoRoot "Directory.Build.props"))).SelectSingleNode("//Version").InnerText
}
Push-Location $repoRoot
try {
    $approvedRuntime = @(
        "Avalonia", "Avalonia.Desktop", "Avalonia.Fonts.Inter",
        "CommunityToolkit.Mvvm", "Irihi.Ursa", "Irihi.Ursa.Themes.Semi", "Lucide.Avalonia",
        "Microsoft.Data.Sqlite", "Microsoft.Extensions.DependencyInjection",
        "Semi.Avalonia", "System.Management"
    )
    $approvedBuildAndTestTools = @(
        "Avalonia.Headless", "coverlet.collector", "Meziantou.Analyzer", "Microsoft.CodeAnalysis.BannedApiAnalyzers",
        "Microsoft.NET.Test.Sdk", "SonarAnalyzer.CSharp", "xunit.v3.mtp-off", "xunit.runner.visualstudio"
    )

    [xml]$packagesXml = Get-Content (Join-Path $repoRoot "Directory.Packages.props") -Raw
    foreach ($node in $packagesXml.Project.ItemGroup.PackageVersion) {
        $id = $node.Include
        if (($approvedRuntime -notcontains $id) -and ($approvedBuildAndTestTools -notcontains $id)) {
            throw "Unapproved dependency detected in Directory.Packages.props: $id"
        }
    }

    [xml]$buildPropsXml = Get-Content (Join-Path $repoRoot "Directory.Build.props") -Raw
    foreach ($pr in $buildPropsXml.SelectNodes("//PackageReference")) {
        if ($pr.PrivateAssets -ne "all") {
            throw "PackageReference '$($pr.Include)' in Directory.Build.props must declare PrivateAssets='all'."
        }
    }

    Get-ChildItem -Path (Join-Path $repoRoot "src") -Filter "*.csproj" -Recurse | ForEach-Object {
        [xml]$projXml = Get-Content $_.FullName -Raw
        foreach ($pr in $projXml.SelectNodes("//PackageReference")) {
            if ($pr.PrivateAssets -eq "all") { continue }
            if ($approvedRuntime -notcontains $pr.Include) {
                throw "Unapproved runtime PackageReference '$($pr.Include)' in $($_.Name)."
            }
        }
    }

    if (Test-Path $OutputDir) {
        Remove-Item -Recurse -Force $OutputDir
    }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    $scFlag = if ($SelfContained) { "--self-contained" } else { "--no-self-contained" }
    $restoreFlag = if ($SelfContained) { @() } else { @("--no-restore") }

    dotnet publish "src/LocalGuard.Broker/LocalGuard.Broker.csproj" -c Release -r win-x64 $scFlag @restoreFlag "-p:Version=$AppVersion" -o $OutputDir
    if ($LASTEXITCODE -ne 0) { throw "Broker publish failed ($LASTEXITCODE)" }

    dotnet publish "src/LocalGuard.App/LocalGuard.App.csproj" -c Release -r win-x64 $scFlag @restoreFlag "-p:Version=$AppVersion" -o $OutputDir
    if ($LASTEXITCODE -ne 0) { throw "App publish failed ($LASTEXITCODE)" }

    $leaks = Get-ChildItem -Path $OutputDir -Recurse -File |
        Where-Object { $_.Name -match 'Meziantou|Sonar|BannedApi|coverlet|xunit|Roslyn' }
    if ($leaks.Count -gt 0) {
        $names = ($leaks | ForEach-Object { $_.Name }) -join ", "
        throw "Build/test analyzer leakage detected in publish output: $names"
    }

    # Whoever gets the program gets the licenses with it
    foreach ($text in "LICENSE", "THIRD-PARTY-NOTICES.md") {
        Copy-Item (Join-Path $repoRoot $text) $OutputDir
    }

    $checksumsFile = Join-Path $OutputDir "checksums.txt"
    $lines = Get-ChildItem -Path $OutputDir -File |
        Where-Object { $_.Name -ne "checksums.txt" } |
        Sort-Object Name |
        ForEach-Object {
            $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $($_.Name)"
        }
    $lines | Set-Content -Path $checksumsFile -Encoding UTF8
    Write-Host "Release artifacts ($($lines.Count) files) + SHA-256 checksums written to $OutputDir"

    if ($BuildInstaller) {
        $iscc = (Get-Command "iscc" -ErrorAction SilentlyContinue)?.Source
        if (-not $iscc) {
            $candidates = @(
                "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
                "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
            )
            $iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        }
        if (-not $iscc) {
            throw "Inno Setup 6 (ISCC.exe) was not found. Install Inno Setup 6 or omit -BuildInstaller."
        }

        New-Item -ItemType Directory -Force -Path $InstallerOutputDir | Out-Null
        $resolvedSrc = (Resolve-Path $OutputDir).Path
        $resolvedInst = (Resolve-Path $InstallerOutputDir).Path
        $issPath = Join-Path $repoRoot "installer\LocalGuard.iss"
        & $iscc "/DMyAppVersion=$AppVersion" "/DSourceDir=$resolvedSrc" "/O$resolvedInst" $issPath
        if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }
    }
}
finally {
    Pop-Location
}
