using System.Globalization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;

namespace LocalGuard.Broker;

/// <summary>The one fixed command for each allowed action. Only values checked by <see cref="BrokerRequestRules"/> get in.</summary>
internal static class BrokerCommands
{
    /// <summary>Each PowerShell only looks after the modules in its own folder.</summary>
    private static (string? File, string[] Args, IReadOnlyDictionary<string, string>? ExtraEnv, bool Supported, string? Error) ForModule(string name, string script, string windowsPowerShell)
    {
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var isForWindowsPowerShell = !Directory.Exists(Path.Combine(programs, "PowerShell", "Modules", name)) && Directory.Exists(Path.Combine(programs, "WindowsPowerShell", "Modules", name));
        var exe = isForWindowsPowerShell ? windowsPowerShell : TrustedProgramLocator.ResolveTrustedPwsh();
        return exe is null
            ? (null, [], null, false, "Trusted PowerShell 7 (pwsh.exe) installation was not found.")
            : (exe, ["-NoProfile", "-Command", script], null, true, null);
    }

    public static (string? File, string[] Args, IReadOnlyDictionary<string, string>? ExtraEnv, bool Supported, string? Error) ResolveCommand(
        BrokerActionId action,
        string? targetId,
        string? targetVersion)
    {
        if (OperatingSystem.IsWindows())
        {
            var systemDir = Environment.SystemDirectory;
            var powershellExe = Path.Combine(systemDir, "WindowsPowerShell", "v1.0", "powershell.exe");
            var dismExe = Path.Combine(systemDir, "dism.exe");
            var netshExe = Path.Combine(systemDir, "netsh.exe");
            var defragExe = Path.Combine(systemDir, "defrag.exe");
            var sfcExe = Path.Combine(systemDir, "sfc.exe");
            var regExe = Path.Combine(systemDir, "reg.exe");
            var wslExe = Path.Combine(systemDir, "wsl.exe");
            var schtasksExe = Path.Combine(systemDir, "schtasks.exe");
            var defenderExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Windows Defender",
                "MpCmdRun.exe");

            switch (action)
            {
                case BrokerActionId.DefenderUpdateSignatures:
                    return (defenderExe, ["-SignatureUpdate"], null, true, null);
                case BrokerActionId.DefenderQuickScan:
                    return (defenderExe, ["-Scan", "-ScanType", "1"], null, true, null);
                case BrokerActionId.EnableDefenderPuaProtection:
                    return (powershellExe, ["-NoProfile", "-Command", "Set-MpPreference -PUAProtection Enabled"], null, true, null);
                case BrokerActionId.DisableSmbV1:
                    return (powershellExe, ["-NoProfile", "-Command", "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"], null, true, null);
                case BrokerActionId.EnableFirewallAllProfiles:
                    return (netshExe, ["advfirewall", "set", "allprofiles", "state", "on"], null, true, null);
                case BrokerActionId.WindowsUpdateInstall:
                    return (powershellExe, ["-NoProfile", "-Command", BrokerScripts.BuildWindowsUpdateInstall(targetId)], null, true, null);
                case BrokerActionId.WindowsDriverInstall:
                    return (powershellExe, ["-NoProfile", "-Command", BrokerScripts.BuildDriverInstall(targetId!)], null, true, null);
                case BrokerActionId.ProtectionTurnOn:
                case BrokerActionId.ProtectionUndo:
                {
                    var (file, args) = ProtectionCommands.Build(action, targetId!, targetVersion, systemDir);
                    return (file, args, null, true, null);
                }
                case BrokerActionId.DismCheckHealth:
                    return (dismExe, ["/Online", "/Cleanup-Image", "/CheckHealth"], null, true, null);
                case BrokerActionId.DismScanHealth:
                    return (dismExe, ["/Online", "/Cleanup-Image", "/ScanHealth"], null, true, null);
                case BrokerActionId.DismRestoreHealth:
                    return (dismExe, ["/Online", "/Cleanup-Image", "/RestoreHealth"], null, true, null);
                case BrokerActionId.DismStartComponentCleanup:
                    return (dismExe, ["/Online", "/Cleanup-Image", "/StartComponentCleanup"], null, true, null);
                case BrokerActionId.OptimizeSystemDrive:
                {
                    var sysDrive = Path.GetPathRoot(Environment.SystemDirectory)?.TrimEnd('\\') ?? "C:";
                    return (defragExe, [sysDrive, "/O"], null, true, null);
                }
                case BrokerActionId.ExportDriversBackup:
                {
                    var destDir = ResolveDriverBackupDirectory(targetId);
                    var programDataLocalGuard = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                        "LocalGuard");
                    if (BrokerProgramHelpers.HasReparsePointInPath(programDataLocalGuard) ||
                        BrokerProgramHelpers.HasReparsePointInPath(destDir))
                    {
                        return (null, [], null, false, "Refusing driver export: destination or parent contains a symlink/junction.");
                    }
                    Directory.CreateDirectory(destDir);
                    return (dismExe, ["/Online", "/Export-Driver", $"/Destination:{destDir}"], null, true, null);
                }
                case BrokerActionId.SfcVerifyOnly:
                    return (sfcExe, ["/verifyonly"], null, true, null);
                case BrokerActionId.SfcScanNow:
                    return (sfcExe, ["/scannow"], null, true, null);
                case BrokerActionId.CreateRestorePoint:
                    return (powershellExe,
                        ["-NoProfile", "-Command", BrokerScripts.BuildCreateRestorePoint(DateTime.Now)],
                        null, true, null);
                case BrokerActionId.WingetInstallPackage:
                {
                    var wingetExe = TrustedWingetLocator.Find();
                    if (wingetExe is null) return (null, [], null, false, "Trusted winget.exe installation was not found.");
                    return string.IsNullOrWhiteSpace(targetVersion)
                        ? (wingetExe, ["install", "--id", targetId!, "--exact", "--accept-source-agreements", "--accept-package-agreements"], null, true, null)
                        : (wingetExe, ["install", "--id", targetId!, "--version", targetVersion, "--exact", "--accept-source-agreements", "--accept-package-agreements"], null, true, null);
                }
                case BrokerActionId.WingetUpgradePackage:
                {
                    var wingetExe = TrustedWingetLocator.Find();
                    if (wingetExe is null) return (null, [], null, false, "Trusted winget.exe installation was not found.");
                    return (wingetExe, ["upgrade", "--id", targetId!, "--exact", "--include-unknown", "--accept-source-agreements", "--accept-package-agreements"], null, true, null);
                }
                case BrokerActionId.WingetRollbackPackage:
                {
                    var wingetExe = TrustedWingetLocator.Find();
                    if (wingetExe is null) return (null, [], null, false, "Trusted winget.exe installation was not found.");
                    return (wingetExe, ["install", "--id", targetId!, "--version", targetVersion!, "--exact", "--force", "--accept-source-agreements", "--accept-package-agreements"], null, true, null);
                }
                case BrokerActionId.WingetUninstallPackage:
                {
                    var wingetExe = TrustedWingetLocator.Find();
                    if (wingetExe is null) return (null, [], null, false, "Trusted winget.exe installation was not found.");
                    return (wingetExe, ["uninstall", "--id", targetId!, "--exact", "--accept-source-agreements"], null, true, null);
                }
                case BrokerActionId.ChocoInstallPackage:
                {
                    var chocoExe = TrustedProgramLocator.ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Chocolatey was not found, or its folder does not belong to the administrators.");
                    return string.IsNullOrWhiteSpace(targetVersion)
                        ? (chocoExe, ["install", targetId!, "-y", "--limit-output"], null, true, null)
                        : (chocoExe, ["install", targetId!, "--version", targetVersion, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoUpgradePackage:
                {
                    var chocoExe = TrustedProgramLocator.ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Chocolatey was not found, or its folder does not belong to the administrators.");
                    return (chocoExe, ["upgrade", targetId!, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoRollbackPackage:
                {
                    var chocoExe = TrustedProgramLocator.ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Chocolatey was not found, or its folder does not belong to the administrators.");
                    return (chocoExe, ["upgrade", targetId!, "--version", targetVersion!, "--allow-downgrade", "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoUninstallPackage:
                {
                    var chocoExe = TrustedProgramLocator.ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Chocolatey was not found, or its folder does not belong to the administrators.");
                    return (chocoExe, ["uninstall", targetId!, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.PowerShellUpdateModule:
                    return ForModule(targetId!, PowerShellModuleScripts.Update(targetId!), powershellExe);
                case BrokerActionId.PowerShellRollbackModule:
                    return ForModule(targetId!, PowerShellModuleScripts.GoBack(targetId!, targetVersion!), powershellExe);
                case BrokerActionId.PowerShellUninstallModule:
                    return ForModule(targetId!, PowerShellModuleScripts.Uninstall(targetId!), powershellExe);
                case BrokerActionId.EnableLsaRunAsPpl:
                    return (regExe, ["add", @"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "/v", "RunAsPPL", "/t", "REG_DWORD", "/d", "1", "/f"], null, true, null);
                case BrokerActionId.EnableCoreDefenderAsrAudit:
                {
                    const string asrScript =
                        "$ids = @('BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550','D4F940AB-401B-4EFC-AADC-AD5F3C50688A','3B576869-A4EC-4529-8536-B80A7769E899','5BEB7EFE-FD9A-4556-801D-275E5FFC04CC','9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2','D1E49AAC-8F56-4280-B9BA-993A6D77406C','E6DB77E5-3DF2-4CF1-B95A-636979351E5B','56A863A9-875E-4185-98A7-B882C64B5CE5'); " +
                        "$actions = @('AuditMode','AuditMode','AuditMode','AuditMode','AuditMode','AuditMode','AuditMode','AuditMode'); " +
                        "Add-MpPreference -AttackSurfaceReductionRules_Ids $ids -AttackSurfaceReductionRules_Actions $actions";
                    return (powershellExe, ["-NoProfile", "-Command", asrScript], null, true, null);
                }
                case BrokerActionId.WslUpdate:
                    return (wslExe, ["--update"], null, true, null);
                case BrokerActionId.WslDistroUpdate:
                    return (wslExe,
                        ["-d", targetId!, "-u", "root", "--", "sh", "-c",
                         "if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold; elif command -v dnf >/dev/null; then dnf upgrade -y; elif command -v pacman >/dev/null; then pacman -Syu --noconfirm; else echo 'No supported package manager found in distro'; exit 1; fi"],
                        null, true, null);
                case BrokerActionId.ScheduleScanTask:
                {
                    var appExe = TrustedProgramLocator.ResolveAppExecutablePath();
                    if (appExe is null) return (null, [], null, false, "Could not locate LocalGuard.App.exe in a verified install directory.");
                    return (schtasksExe, BrokerSchedule.BuildScheduleTaskArgs(appExe, targetId, unattendedUpdate: false), null, true, null);
                }
                case BrokerActionId.ScheduleUnattendedUpdateTask:
                {
                    var appExe = TrustedProgramLocator.ResolveAppExecutablePath();
                    if (appExe is null) return (null, [], null, false, "Could not locate LocalGuard.App.exe in a verified install directory.");
                    return (schtasksExe, BrokerSchedule.BuildScheduleTaskArgs(appExe, targetId, unattendedUpdate: true), null, true, null);
                }
                case BrokerActionId.RemoveScheduledScanTask:
                    return (schtasksExe, ["/Delete", "/TN", @"LocalGuard\ScheduledScan", "/F"], null, true, null);
                case BrokerActionId.RemoveAutoUpdateTask:
                    return (schtasksExe, ["/Delete", "/TN", @"LocalGuard\AutoUpdate", "/F"], null, true, null);
                case BrokerActionId.CollectPrivilegedHardwareProbe:
                {
                    const string privProbeScript =
                        "$err = @(); $disks = @(); try { Get-PhysicalDisk | ForEach-Object { " +
                        "$rc = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; " +
                        "$disks += [pscustomobject]@{ FriendlyName=$_.FriendlyName; DeviceId=$_.DeviceId; Wear=$rc.Wear; Temperature=$rc.Temperature; PowerOnHours=$rc.PowerOnHours; ReadErrorsUncorrected=$rc.ReadErrorsUncorrected; WriteErrorsUncorrected=$rc.WriteErrorsUncorrected } } } catch { $err += 'Drives: ' + $_.Exception.Message }; " +
                        "$tpm = $null; try { $t = Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop | Select-Object -First 1; " +
                        "if ($t) { $tpm = [pscustomobject]@{ SpecVersion=$t.SpecVersion; IsEnabled=$t.IsEnabled_InitialValue; IsActivated=$t.IsActivated_InitialValue; IsOwned=$t.IsOwned_InitialValue } } } catch { $err += 'TPM: ' + $_.Exception.Message }; " +
                        "$mit = $null; try { $m = Get-ProcessMitigation -System -ErrorAction Stop; " +
                        "$mit = [pscustomobject]@{ DepEnabled=($m.Dep.Enable -ne 'OFF'); AslrBottomUp=($m.Aslr.BottomUp -ne 'OFF'); CfgEnabled=($m.Cfg.Enable -ne 'OFF'); SehopEnabled=($m.SEHOP.Enable -ne 'OFF') } } catch { $err += 'Exploit protection: ' + $_.Exception.Message }; " +
                        "$exc = $null; try { $p = Get-MpPreference -ErrorAction Stop; " +
                        "$exc = [pscustomobject]@{ Paths=@($p.ExclusionPath | Where-Object { $_ }); Processes=@($p.ExclusionProcess | Where-Object { $_ }); Extensions=@($p.ExclusionExtension | Where-Object { $_ }) } } catch { $err += 'Defender exceptions: ' + $_.Exception.Message }; " +
                        "$payload = [pscustomobject]@{ CapturedUtc=(Get-Date).ToUniversalTime().ToString('o'); Disks=$disks; Tpm=$tpm; ExploitProtection=$mit; DefenderExclusions=$exc; Errors=$err } | ConvertTo-Json -Depth 5 -Compress; " +
                        "Write-Output ('LOCALGUARD_PRIV_PROBE_JSON:' + $payload)";
                    return (powershellExe, ["-NoProfile", "-Command", privProbeScript], null, true, null);
                }
                default:
                    return (null, [], null, false, null);
            }
        }

        if (OperatingSystem.IsMacOS())
        {
            return action switch
            {
                BrokerActionId.MacSoftwareUpdateInstall => ("/usr/sbin/softwareupdate", targetId is null ? ["--install", "--all"] : ["--install", targetId], null, true, null),
                _ => (null, [], null, false, null)
            };
        }

        if (OperatingSystem.IsLinux())
        {
            var aptEnv = new Dictionary<string, string>(StringComparer.Ordinal) { ["DEBIAN_FRONTEND"] = "noninteractive" };
            var aptGet = TrustedProgramLocator.ResolveFirstExisting(["/usr/bin/apt-get", "/bin/apt-get"]) ?? "/usr/bin/apt-get";
            var dnf = TrustedProgramLocator.ResolveFirstExisting(["/usr/bin/dnf", "/bin/dnf"]) ?? "/usr/bin/dnf";
            var pacman = TrustedProgramLocator.ResolveFirstExisting(["/usr/bin/pacman", "/bin/pacman"]) ?? "/usr/bin/pacman";
            var snap = TrustedProgramLocator.ResolveFirstExisting(["/usr/bin/snap", "/snap/bin/snap"]) ?? "/usr/bin/snap";

            return action switch
            {
                BrokerActionId.AptUpgradePackage => (aptGet, ["install", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--", targetId!], aptEnv, true, null),
                BrokerActionId.AptRollbackPackage => (aptGet, ["install", "-y", "--allow-downgrades", "--", $"{targetId}={targetVersion}"], aptEnv, true, null),
                BrokerActionId.AptRemovePackage => (aptGet, ["remove", "-y", "--", targetId!], aptEnv, true, null),
                BrokerActionId.DnfUpgradePackage => (dnf, ["upgrade", "-y", "--", targetId!], null, true, null),
                BrokerActionId.DnfRollbackPackage => (dnf, ["downgrade", "-y", "--", $"{targetId}-{targetVersion}"], null, true, null),
                BrokerActionId.DnfRemovePackage => (dnf, ["remove", "-y", "--", targetId!], null, true, null),
                BrokerActionId.PacmanUpgradePackage => (pacman, ["-S", "--noconfirm", "--", targetId!], null, true, null),
                BrokerActionId.PacmanRemovePackage => (pacman, ["-R", "--noconfirm", "--", targetId!], null, true, null),
                BrokerActionId.SnapRefreshPackage => (snap, ["refresh", "--", targetId!], null, true, null),
                BrokerActionId.SnapRevertPackage => (snap, ["revert", "--", targetId!], null, true, null),
                BrokerActionId.SnapRemovePackage => (snap, ["remove", "--", targetId!], null, true, null),
                _ => (null, [], null, false, null)
            };
        }

        return (null, [], null, false, null);
    }

    public static string ResolveDriverBackupDirectory(string? slug)
    {
        var safeSlug = !string.IsNullOrWhiteSpace(slug) &&
                       slug.Length <= 64 &&
                       !slug.Equals(".", StringComparison.Ordinal) &&
                       !slug.Contains("..", StringComparison.Ordinal) &&
                       BrokerRequestRules.SafeSimpleIdentifierRegex().IsMatch(slug)
            ? slug
            : $"drivers-{DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}";

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "LocalGuard",
            "driver-backups",
            safeSlug);
    }
}
