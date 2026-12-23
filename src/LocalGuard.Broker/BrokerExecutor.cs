using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Broker;

public static partial class BrokerExecutor
{
    private const int MaxRetainedOutputChars = 1_048_576;

    // Forbid leading '-', '..', spaces, quotes, and path slashes for standard package IDs
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePackageIdRegex();

    // Homebrew supports optional tap/formula (max 2 slashes), never leading '/' and never '.rb'
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*(?:/[A-Za-z0-9][A-Za-z0-9._+-]*){0,2}$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeHomebrewFormulaRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeSimpleIdentifierRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeVersionRegex();

    // softwareupdate labels contain spaces; they are passed as one argument and may never start with '-'
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._ /\-()+:]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeMacUpdateLabelRegex();

    [GeneratedRegex(@"^(?:DAILY|WEEKLY:(?:MON|TUE|WED|THU|FRI|SAT|SUN))@(?:[01]\d|2[0-3]):[0-5]\d(?:\|[A-Z0-9:,+_-]{1,220})?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeScheduleSpecRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{2,24}$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeScheduleSourceIdRegex();

    internal sealed record ParsedScheduleSpec(
        string Cadence,
        string? Day,
        string TimePart,
        bool Online,
        bool Notify,
        bool Cleanup,
        IReadOnlyList<string> OnlySources);

    public static (bool IsValid, string? Error) ValidateRequest(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ValidateActionAndTarget(request.Action, request.TargetId, request.TargetVersion);
    }

    public static (bool IsValid, string? Error) ValidateStep(BrokerBatchStep step)
    {
        ArgumentNullException.ThrowIfNull(step);
        return ValidateActionAndTarget(step.Action, step.TargetId, step.TargetVersion);
    }

    public static (bool IsValid, string? Error) ValidateBatch(BrokerBatchRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.SessionToken))
        {
            return (false, "Batch request requires a non-empty SessionToken.");
        }

        if (request.Steps.Count == 0)
        {
            return (false, "Batch request must contain at least one step.");
        }

        for (var i = 0; i < request.Steps.Count; i++)
        {
            var (ok, err) = ValidateStep(request.Steps[i]);
            if (!ok)
            {
                return (false, $"Batch rejected at step #{i + 1} ({request.Steps[i].Action}): {err}");
            }
        }

        return (true, null);
    }

    private static (bool IsValid, string? Error) ValidateActionAndTarget(
        BrokerActionId action,
        string? targetId,
        string? targetVersion)
    {
        if (!Enum.IsDefined(action))
        {
            return (false, "Action is not in the BrokerActionId allowlist.");
        }

        if (action == BrokerActionId.HomebrewUpgradePackage)
        {
            if (string.IsNullOrWhiteSpace(targetId) || targetId.Length > 128 ||
                targetId.Contains("..", StringComparison.Ordinal) ||
                targetId.Contains('…') ||
                targetId.EndsWith(".rb", StringComparison.OrdinalIgnoreCase) ||
                !SafeHomebrewFormulaRegex().IsMatch(targetId))
            {
                return (false, "Homebrew TargetId is missing or contains disallowed characters.");
            }
        }

        if (action is BrokerActionId.WingetInstallPackage
            or BrokerActionId.WingetUpgradePackage
            or BrokerActionId.WingetRollbackPackage
            or BrokerActionId.WingetUninstallPackage
            or BrokerActionId.ChocoInstallPackage
            or BrokerActionId.ChocoUpgradePackage
            or BrokerActionId.ChocoRollbackPackage
            or BrokerActionId.ChocoUninstallPackage
            or BrokerActionId.AptUpgradePackage
            or BrokerActionId.AptRollbackPackage
            or BrokerActionId.AptRemovePackage
            or BrokerActionId.DnfUpgradePackage
            or BrokerActionId.DnfRollbackPackage
            or BrokerActionId.DnfRemovePackage
            or BrokerActionId.PacmanUpgradePackage
            or BrokerActionId.PacmanRemovePackage
            or BrokerActionId.SnapRefreshPackage
            or BrokerActionId.SnapRevertPackage
            or BrokerActionId.SnapRemovePackage)
        {
            if (string.IsNullOrWhiteSpace(targetId) || targetId.Length > 128 ||
                targetId.Contains("..", StringComparison.Ordinal) ||
                targetId.Contains('…') ||
                !SafePackageIdRegex().IsMatch(targetId))
            {
                return (false, "TargetId is missing or contains disallowed characters.");
            }
        }

        if (action is BrokerActionId.PowerShellUpdateModule
            or BrokerActionId.PowerShellRollbackModule
            or BrokerActionId.PowerShellUninstallModule
            or BrokerActionId.MicrosoftStoreUninstallPackage
            or BrokerActionId.WslDistroUpdate)
        {
            if (string.IsNullOrWhiteSpace(targetId) || targetId.Length > 128 ||
                targetId.Contains("..", StringComparison.Ordinal) ||
                targetId.Equals(".", StringComparison.Ordinal) ||
                !SafeSimpleIdentifierRegex().IsMatch(targetId))
            {
                return (false, $"{action} requires a simple alphanumeric/._- TargetId without leading hyphens.");
            }
        }

        // A missing target means "install everything pending", which only the explicit Install Windows Updates action requests.
        if (action == BrokerActionId.WindowsUpdateInstall && targetId is not null && !Guid.TryParseExact(targetId, "D", out _))
        {
            return (false, "WindowsUpdateInstall TargetId must be a Windows Update identifier (GUID).");
        }

        // Drivers are only ever installed one by one, so a missing target is refused here
        if (action == BrokerActionId.WindowsDriverInstall && !Guid.TryParseExact(targetId, "D", out _))
        {
            return (false, "WindowsDriverInstall requires the Windows Update identifier (GUID) of one driver.");
        }

        if (action is BrokerActionId.ProtectionTurnOn or BrokerActionId.ProtectionUndo)
        {
            if ((action == BrokerActionId.ProtectionUndo) != (targetVersion is not null)) return (false, "Only ProtectionUndo takes a previous value, and it requires one.");
            if (ProtectionCatalog.ValidateChange(targetId, targetVersion) is { } problem) return (false, problem);
        }

        if (action == BrokerActionId.MacSoftwareUpdateInstall && targetId is not null &&
            (targetId.Length > 160 || targetId.Contains("..", StringComparison.Ordinal) || !SafeMacUpdateLabelRegex().IsMatch(targetId)))
        {
            return (false, "MacSoftwareUpdateInstall TargetId contains disallowed characters.");
        }

        if (action == BrokerActionId.ExportDriversBackup && !string.IsNullOrWhiteSpace(targetId))
        {
            if (targetId.Length > 64 ||
                targetId.Equals(".", StringComparison.Ordinal) ||
                targetId.Contains("..", StringComparison.Ordinal) ||
                targetId.Contains('/') ||
                targetId.Contains('\\') ||
                !SafeSimpleIdentifierRegex().IsMatch(targetId))
            {
                return (false, "ExportDriversBackup TargetId slug may contain only alphanumeric, ., _, or - characters.");
            }
        }

        if (action is BrokerActionId.ScheduleScanTask or BrokerActionId.ScheduleUnattendedUpdateTask &&
            !string.IsNullOrWhiteSpace(targetId))
        {
            if (!TryParseScheduleSpec(targetId, unattendedUpdate: action == BrokerActionId.ScheduleUnattendedUpdateTask, out _, out var scheduleError))
            {
                return (false, $"{action} TargetId invalid: {scheduleError}");
            }
        }

        if (action is BrokerActionId.WingetRollbackPackage
            or BrokerActionId.ChocoRollbackPackage
            or BrokerActionId.PowerShellRollbackModule
            or BrokerActionId.AptRollbackPackage
            or BrokerActionId.DnfRollbackPackage)
        {
            if (string.IsNullOrWhiteSpace(targetVersion) || targetVersion.Length > 64 ||
                targetVersion.Contains("..", StringComparison.Ordinal) ||
                targetVersion.Contains('…') ||
                !SafeVersionRegex().IsMatch(targetVersion))
            {
                return (false, $"TargetVersion is missing or invalid for {action}.");
            }
        }

        if (action is BrokerActionId.WingetInstallPackage or BrokerActionId.ChocoInstallPackage &&
            !string.IsNullOrWhiteSpace(targetVersion))
        {
            if (targetVersion.Length > 64 ||
                targetVersion.Contains("..", StringComparison.Ordinal) ||
                targetVersion.Contains('…') ||
                !SafeVersionRegex().IsMatch(targetVersion))
            {
                return (false, $"Optional TargetVersion is invalid for {action}.");
            }
        }

        return (true, null);
    }

    public static async Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken ct = default)
    {
        var (isValid, error) = ValidateRequest(request);
        if (!isValid)
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 2,
                Summary = error ?? "Invalid broker request.",
                RedactedOutput = error ?? "Invalid broker request."
            };
        }

        if (request.Action == BrokerActionId.CleanupWindowsTempAndDeliveryOpt)
        {
            return await ExecuteWindowsTempAndDeliveryOptAsync(null, ct).ConfigureAwait(false);
        }

        var (file, args, extraEnv, osSupported, err) = ResolveCommand(request.Action, request.TargetId, request.TargetVersion);
        if (!osSupported || file is null)
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 3,
                Summary = err ?? $"Action '{request.Action}' is not supported on this operating system.",
                RedactedOutput = err ?? string.Empty
            };
        }

        return await RunAllowlistedProcessAsync(file, args, request.Action, extraEnv, null, ct).ConfigureAwait(false);
    }

    public static async Task<BrokerBatchResult> ExecuteBatchAsync(
        BrokerBatchRequest request,
        Action<BrokerStreamEvent>? emit,
        CancellationToken ct = default)
    {
        var batchResult = new BrokerBatchResult();

        var (valid, validationErr) = ValidateBatch(request);
        if (!valid)
        {
            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "Error",
                Message = validationErr ?? "Batch validation failed.",
                ExitCode = 2,
                Succeeded = false
            });
            batchResult.Succeeded = false;
            batchResult.FailedCount = request.Steps.Count;
            return batchResult;
        }

        foreach (var step in request.Steps)
        {
            if (ct.IsCancellationRequested)
            {
                batchResult.Cancelled = true;
                emit?.Invoke(new BrokerStreamEvent
                {
                    EventType = "Error",
                    StepId = step.StepId,
                    Message = $"Cancelled before running {step.DisplayName}.",
                    Succeeded = false
                });
                break;
            }

            var label = string.IsNullOrWhiteSpace(step.DisplayName)
                ? $"{step.Action} {step.TargetId}".Trim()
                : step.DisplayName;

            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "StepStarted",
                StepId = step.StepId,
                Message = $"Starting {label}..."
            });

            BrokerResult stepRes;
            if (step.Action == BrokerActionId.CleanupWindowsTempAndDeliveryOpt)
            {
                stepRes = await ExecuteWindowsTempAndDeliveryOptAsync(
                    line => emit?.Invoke(new BrokerStreamEvent
                    {
                        EventType = "OutputLine",
                        StepId = step.StepId,
                        Message = line
                    }),
                    ct).ConfigureAwait(false);
            }
            else
            {
                var (file, args, extraEnv, osSupported, err) = ResolveCommand(step.Action, step.TargetId, step.TargetVersion);
                if (!osSupported || file is null)
                {
                    stepRes = new BrokerResult
                    {
                        Succeeded = false,
                        ExitCode = 3,
                        Summary = err ?? $"Action '{step.Action}' is not supported on this operating system.",
                        RedactedOutput = err ?? string.Empty
                    };
                }
                else
                {
                    stepRes = await RunAllowlistedProcessAsync(
                        file,
                        args,
                        step.Action,
                        extraEnv,
                        line => emit?.Invoke(new BrokerStreamEvent
                        {
                            EventType = "OutputLine",
                            StepId = step.StepId,
                            Message = line
                        }),
                        ct).ConfigureAwait(false);
                }
            }

            batchResult.StepResults.Add(new BrokerStepResult
            {
                StepId = step.StepId,
                Action = step.Action,
                TargetId = step.TargetId,
                Succeeded = stepRes.Succeeded,
                ExitCode = stepRes.ExitCode,
                Summary = stepRes.Summary,
                RedactedOutput = stepRes.RedactedOutput
            });

            if (stepRes.Succeeded) batchResult.CompletedCount++;
            else batchResult.FailedCount++;

            emit?.Invoke(new BrokerStreamEvent
            {
                EventType = "StepCompleted",
                StepId = step.StepId,
                Message = stepRes.Summary,
                ExitCode = stepRes.ExitCode,
                Succeeded = stepRes.Succeeded
            });

            if (ct.IsCancellationRequested || stepRes.ExitCode == 1223)
            {
                batchResult.Cancelled = true;
                break;
            }
        }

        batchResult.Succeeded = !batchResult.Cancelled && batchResult.FailedCount == 0;
        emit?.Invoke(new BrokerStreamEvent
        {
            EventType = "BatchCompleted",
            Message = $"Batch finished: {batchResult.CompletedCount} succeeded, {batchResult.FailedCount} failed{(batchResult.Cancelled ? " (cancelled)" : "")}.",
            Succeeded = batchResult.Succeeded,
            ExitCode = batchResult.Succeeded ? 0 : 1
        });

        return batchResult;
    }

    private static (string? File, string[] Args, IReadOnlyDictionary<string, string>? ExtraEnv, bool Supported, string? Error) ResolveCommand(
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
                    var chocoExe = ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Trusted Chocolatey installation was not found.");
                    return string.IsNullOrWhiteSpace(targetVersion)
                        ? (chocoExe, ["install", targetId!, "-y", "--limit-output"], null, true, null)
                        : (chocoExe, ["install", targetId!, "--version", targetVersion, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoUpgradePackage:
                {
                    var chocoExe = ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Trusted Chocolatey installation was not found.");
                    return (chocoExe, ["upgrade", targetId!, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoRollbackPackage:
                {
                    var chocoExe = ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Trusted Chocolatey installation was not found.");
                    return (chocoExe, ["upgrade", targetId!, "--version", targetVersion!, "--allow-downgrade", "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.ChocoUninstallPackage:
                {
                    var chocoExe = ResolveTrustedChoco();
                    if (chocoExe is null) return (null, [], null, false, "Trusted Chocolatey installation was not found.");
                    return (chocoExe, ["uninstall", targetId!, "-y", "--limit-output"], null, true, null);
                }
                case BrokerActionId.PowerShellUpdateModule:
                {
                    var pwshExe = ResolveTrustedPwsh();
                    if (pwshExe is null) return (null, [], null, false, "Trusted PowerShell 7 (pwsh.exe) installation was not found.");
                    return (pwshExe, ["-NoProfile", "-Command", $"Update-Module -Name '{targetId}' -AcceptLicense -Force"], null, true, null);
                }
                case BrokerActionId.PowerShellRollbackModule:
                {
                    var pwshExe = ResolveTrustedPwsh();
                    if (pwshExe is null) return (null, [], null, false, "Trusted PowerShell 7 (pwsh.exe) installation was not found.");
                    return (pwshExe, ["-NoProfile", "-Command", $"Install-Module -Name '{targetId}' -RequiredVersion '{targetVersion}' -Force -AllowClobber -AcceptLicense"], null, true, null);
                }
                case BrokerActionId.PowerShellUninstallModule:
                {
                    var pwshExe = ResolveTrustedPwsh();
                    if (pwshExe is null) return (null, [], null, false, "Trusted PowerShell 7 (pwsh.exe) installation was not found.");
                    return (pwshExe, ["-NoProfile", "-Command", $"Uninstall-Module -Name '{targetId}' -AllVersions -Force"], null, true, null);
                }
                case BrokerActionId.MicrosoftStoreUninstallPackage:
                    return (powershellExe, ["-NoProfile", "-Command", $"Get-AppxPackage -Name '{targetId}' | Remove-AppxPackage"], null, true, null);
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
                    var appExe = ResolveAppExecutablePath();
                    if (appExe is null) return (null, [], null, false, "Could not locate LocalGuard.App.exe in a verified install directory.");
                    return (schtasksExe, BuildScheduleTaskArgs(appExe, targetId, unattendedUpdate: false), null, true, null);
                }
                case BrokerActionId.ScheduleUnattendedUpdateTask:
                {
                    var appExe = ResolveAppExecutablePath();
                    if (appExe is null) return (null, [], null, false, "Could not locate LocalGuard.App.exe in a verified install directory.");
                    return (schtasksExe, BuildScheduleTaskArgs(appExe, targetId, unattendedUpdate: true), null, true, null);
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
                        "$mit = [pscustomobject]@{ DepEnabled=($m.Dep.Enable -eq 'ON'); AslrBottomUp=($m.Aslr.BottomUp -eq 'ON'); CfgEnabled=($m.ControlFlowGuard.Enable -eq 'ON'); SehopEnabled=($m.SEHOP.Enable -eq 'ON') } } catch { $err += 'Exploit protection: ' + $_.Exception.Message }; " +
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
                BrokerActionId.HomebrewUpgradePackage => (ResolveFirstExisting(["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]), ["upgrade", "--", targetId!], null, true, null),
                BrokerActionId.MacSoftwareUpdateInstall => ("/usr/sbin/softwareupdate", targetId is null ? ["--install", "--all"] : ["--install", targetId], null, true, null),
                _ => (null, [], null, false, null)
            };
        }

        if (OperatingSystem.IsLinux())
        {
            var aptEnv = new Dictionary<string, string>(StringComparer.Ordinal) { ["DEBIAN_FRONTEND"] = "noninteractive" };
            var aptGet = ResolveFirstExisting(["/usr/bin/apt-get", "/bin/apt-get"]) ?? "/usr/bin/apt-get";
            var dnf = ResolveFirstExisting(["/usr/bin/dnf", "/bin/dnf"]) ?? "/usr/bin/dnf";
            var pacman = ResolveFirstExisting(["/usr/bin/pacman", "/bin/pacman"]) ?? "/usr/bin/pacman";
            var snap = ResolveFirstExisting(["/usr/bin/snap", "/snap/bin/snap"]) ?? "/usr/bin/snap";

            return action switch
            {
                BrokerActionId.AptUpdateMetadata => (aptGet, ["update"], aptEnv, true, null),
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

    private static async Task<BrokerResult> ExecuteWindowsTempAndDeliveryOptAsync(Action<string>? onLine, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 3,
                Summary = "CleanupWindowsTempAndDeliveryOpt is only supported on Windows."
            };
        }

        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var tempRoot = Path.Combine(winDir, "Temp");
        var (removedCount, skippedCount) = (0, 0);

        try
        {
            (removedCount, skippedCount) = await Task.Run(() => CleanupWindowsTempSafe(tempRoot, TimeSpan.FromDays(7), ct), ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 1223,
                Summary = "CleanupWindowsTempAndDeliveryOpt cancelled.",
                RedactedOutput = $"RemovedFiles={removedCount}; SkippedInUse={skippedCount} (cancelled)"
            };
        }

        var line = $"RemovedFiles={removedCount}; SkippedInUse={skippedCount}";
        onLine?.Invoke(line);

        var powershellExe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        const string doScript =
            "if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) { " +
            "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue | Out-Null }; " +
            "Write-Output 'DeliveryOptimizationCleanupDone'";

        var doRes = await RunAllowlistedProcessAsync(
            powershellExe,
            ["-NoProfile", "-Command", doScript],
            BrokerActionId.CleanupWindowsTempAndDeliveryOpt,
            null,
            onLine,
            ct).ConfigureAwait(false);

        doRes.RedactedOutput = string.IsNullOrWhiteSpace(doRes.RedactedOutput)
            ? line
            : $"{line}\n{doRes.RedactedOutput}";
        return doRes;
    }

    // Reparse-point-safe Windows\Temp pruning (eliminates CWE-59 PowerShell -Recurse symlink traversal)
    internal static (int Removed, int Skipped) CleanupWindowsTempSafe(string tempRoot, TimeSpan minAge, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tempRoot) || !Directory.Exists(tempRoot))
        {
            return (0, 0);
        }

        if (BrokerProgramHelpers.HasReparsePointInPath(tempRoot))
        {
            return (0, 1);
        }

        var cutoff = DateTime.UtcNow - minAge;
        var (removed, skipped) = (0, 0);
        var pendingDirs = new Stack<string>();
        var visitedDirs = new List<string>();
        pendingDirs.Push(Path.GetFullPath(tempRoot));

        while (pendingDirs.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = pendingDirs.Pop();

            try
            {
                var dirAttrs = File.GetAttributes(dir);
                if ((dirAttrs & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0)
                        {
                            pendingDirs.Push(sub);
                            visitedDirs.Add(sub);
                        }
                    }
                    catch (Exception skip) when (skip is IOException or UnauthorizedAccessException)
                    {
                        skipped++;
                    }
                }

                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var fileAttrs = File.GetAttributes(file);
                        if ((fileAttrs & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }

                        if (File.GetLastWriteTimeUtc(file) < cutoff)
                        {
                            if ((fileAttrs & FileAttributes.ReadOnly) != 0)
                            {
                                File.SetAttributes(file, fileAttrs & ~FileAttributes.ReadOnly);
                            }

                            File.Delete(file);
                            removed++;
                        }
                    }
                    catch (Exception skip) when (skip is IOException or UnauthorizedAccessException)
                    {
                        skipped++; // in use
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped++;
            }
        }

        // Remove empty non-reparse subdirectories deepest-first
        for (var i = visitedDirs.Count - 1; i >= 0; i--)
        {
            try
            {
                var sub = visitedDirs[i];
                if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0 &&
                    !Directory.EnumerateFileSystemEntries(sub).Any())
                {
                    Directory.Delete(sub, recursive: false);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Quiet: somebody put a file into the empty folder in the meantime, so it stays
            }
        }

        return (removed, skipped);
    }

    private static string? ResolveTrustedPwsh()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "PowerShell", "7", "pwsh.exe")
        };
        return ResolveFirstExisting(candidates);
    }

    private static string? ResolveTrustedChoco()
    {
        var candidate = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "chocolatey", "bin", "choco.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    private static string? ResolveFirstExisting(IEnumerable<string> candidates)
    {
        foreach (var path in candidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                return path;
            }
        }
        return null;
    }

    public static string ResolveDriverBackupDirectory(string? slug)
    {
        var safeSlug = !string.IsNullOrWhiteSpace(slug) &&
                       slug.Length <= 64 &&
                       !slug.Equals(".", StringComparison.Ordinal) &&
                       !slug.Contains("..", StringComparison.Ordinal) &&
                       SafeSimpleIdentifierRegex().IsMatch(slug)
            ? slug
            : $"drivers-{DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}";

        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "LocalGuard",
            "driver-backups",
            safeSlug);
    }

    public static string? ResolveAppExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory;
        var direct = Path.Combine(baseDir, "LocalGuard.App.exe");
        if (File.Exists(direct) && !BrokerProgramHelpers.HasReparsePointInPath(direct))
        {
            return direct;
        }

#if DEBUG
        foreach (var config in new[] { "Release", "Debug" })
        {
            var devSibling = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "LocalGuard.App", "bin", config, "net10.0", "LocalGuard.App.exe"));
            if (File.Exists(devSibling) && !BrokerProgramHelpers.HasReparsePointInPath(devSibling))
            {
                return devSibling;
            }
        }
#endif
        return null;
    }

    internal static bool TryParseScheduleSpec(
        string? scheduleSpec,
        bool unattendedUpdate,
        out ParsedScheduleSpec? parsed,
        out string? error)
    {
        parsed = null;
        error = null;

        var candidate = string.IsNullOrWhiteSpace(scheduleSpec)
            ? "WEEKLY:SUN@10:00"
            : scheduleSpec.Trim();

        if (!SafeScheduleSpecRegex().IsMatch(candidate))
        {
            error = "Expected DAILY@HH:mm or WEEKLY:DAY@HH:mm with optional |OPTIONS suffix.";
            return false;
        }

        string basePart;
        string? optionsPart = null;
        var pipeIdx = candidate.IndexOf('|', StringComparison.Ordinal);
        if (pipeIdx >= 0)
        {
            basePart = candidate[..pipeIdx].ToUpperInvariant();
            optionsPart = candidate[(pipeIdx + 1)..];
        }
        else
        {
            basePart = candidate.ToUpperInvariant();
        }

        var atIdx = basePart.IndexOf('@', StringComparison.Ordinal);
        var cadencePart = basePart[..atIdx];
        var timePart = basePart[(atIdx + 1)..];
        string cadence;
        string? day = null;
        if (cadencePart.Equals("DAILY", StringComparison.Ordinal))
        {
            cadence = "DAILY";
        }
        else
        {
            cadence = "WEEKLY";
            day = cadencePart[7..10];
        }

        var online = true;
        var notify = true;
        var cleanup = false;
        var onlySources = new List<string>();
        bool? seenOnline = null;
        bool? seenNotify = null;
        bool? seenCleanup = null;
        var seenOnly = false;

        if (optionsPart is not null)
        {
            if (optionsPart.Length == 0)
            {
                error = "Schedule options after '|' cannot be empty.";
                return false;
            }

            var tokens = optionsPart.Split(',', StringSplitOptions.None);
            foreach (var rawToken in tokens)
            {
                var token = rawToken.Trim();
                if (token.Length == 0)
                {
                    error = "Empty option token in schedule spec.";
                    return false;
                }

                if (token.Equals("ONLINE", StringComparison.OrdinalIgnoreCase) ||
                    token.Equals("OFFLINE", StringComparison.OrdinalIgnoreCase))
                {
                    if (unattendedUpdate)
                    {
                        error = "ONLINE/OFFLINE options are only valid for scheduled scans.";
                        return false;
                    }
                    if (seenOnline.HasValue)
                    {
                        error = "Duplicate or conflicting ONLINE/OFFLINE option.";
                        return false;
                    }
                    online = token.Equals("ONLINE", StringComparison.OrdinalIgnoreCase);
                    seenOnline = online;
                }
                else if (token.Equals("NOTIFY", StringComparison.OrdinalIgnoreCase) ||
                         token.Equals("SILENT", StringComparison.OrdinalIgnoreCase))
                {
                    if (seenNotify.HasValue)
                    {
                        error = "Duplicate or conflicting NOTIFY/SILENT option.";
                        return false;
                    }
                    notify = token.Equals("NOTIFY", StringComparison.OrdinalIgnoreCase);
                    seenNotify = notify;
                }
                else if (token.Equals("CLEANUP", StringComparison.OrdinalIgnoreCase) ||
                         token.Equals("NOCLEANUP", StringComparison.OrdinalIgnoreCase))
                {
                    if (!unattendedUpdate)
                    {
                        error = "CLEANUP/NOCLEANUP options are only valid for scheduled auto-updates.";
                        return false;
                    }
                    if (seenCleanup.HasValue)
                    {
                        error = "Duplicate or conflicting CLEANUP/NOCLEANUP option.";
                        return false;
                    }
                    cleanup = token.Equals("CLEANUP", StringComparison.OrdinalIgnoreCase);
                    seenCleanup = cleanup;
                }
                else if (token.StartsWith("ONLY:", StringComparison.OrdinalIgnoreCase))
                {
                    if (!unattendedUpdate)
                    {
                        error = "ONLY filter is only valid for scheduled auto-updates.";
                        return false;
                    }
                    if (seenOnly)
                    {
                        error = "Duplicate ONLY option.";
                        return false;
                    }
                    seenOnly = true;

                    var rawList = token[5..];
                    var sources = rawList.Split('+', StringSplitOptions.None);
                    if (sources.Length is < 1 or > 12)
                    {
                        error = "ONLY option must specify between 1 and 12 manager IDs.";
                        return false;
                    }

                    foreach (var src in sources)
                    {
                        if (!SafeScheduleSourceIdRegex().IsMatch(src))
                        {
                            error = $"Invalid manager ID '{src}' in schedule ONLY filter.";
                            return false;
                        }
                        if (!onlySources.Contains(src, StringComparer.OrdinalIgnoreCase))
                        {
                            onlySources.Add(src);
                        }
                    }
                }
                else
                {
                    error = $"Unknown schedule option '{token}'.";
                    return false;
                }
            }
        }

        parsed = new ParsedScheduleSpec(cadence, day, timePart, online, notify, cleanup, onlySources);
        return true;
    }

    public static string[] BuildScheduleTaskArgs(string appExe, string? scheduleSpec, bool unattendedUpdate = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appExe);

        if (!TryParseScheduleSpec(scheduleSpec, unattendedUpdate, out var parsed, out var err) || parsed is null)
        {
            throw new ArgumentException($"Invalid schedule specification '{scheduleSpec}'. {err}", nameof(scheduleSpec));
        }

        var taskName = unattendedUpdate ? @"LocalGuard\AutoUpdate" : @"LocalGuard\ScheduledScan";
        var argParts = new List<string>();
        if (unattendedUpdate)
        {
            argParts.Add($"\"{appExe}\"");
            argParts.Add("--headless-update");
            argParts.Add("--profile");
            argParts.Add("conservative");
            if (parsed.OnlySources.Count > 0)
            {
                argParts.Add("--only");
                argParts.Add(string.Join(",", parsed.OnlySources));
            }
            if (parsed.Cleanup) argParts.Add("--cleanup");
            if (parsed.Notify) argParts.Add("--notify");
        }
        else
        {
            argParts.Add($"\"{appExe}\"");
            argParts.Add("--headless-scan");
            if (parsed.Online) argParts.Add("--online");
            if (parsed.Notify) argParts.Add("--notify");
        }

        var cliArgs = string.Join(" ", argParts);

        if (parsed.Cadence.Equals("DAILY", StringComparison.Ordinal))
        {
            return
            [
                "/Create", "/TN", taskName,
                "/SC", "DAILY", "/ST", parsed.TimePart,
                "/TR", cliArgs, "/RL", "LIMITED", "/F"
            ];
        }

        return
        [
            "/Create", "/TN", taskName,
            "/SC", "WEEKLY", "/D", parsed.Day!, "/ST", parsed.TimePart,
            "/TR", cliArgs, "/RL", "LIMITED", "/F"
        ];
    }

    private static TimeSpan GetActionTimeout(BrokerActionId action) =>
        action is BrokerActionId.WindowsUpdateInstall
            or BrokerActionId.WindowsDriverInstall
            or BrokerActionId.DismRestoreHealth
            or BrokerActionId.DismScanHealth
            or BrokerActionId.DismStartComponentCleanup
            or BrokerActionId.SfcScanNow
            or BrokerActionId.WslDistroUpdate
            or BrokerActionId.MacSoftwareUpdateInstall
            ? TimeSpan.FromMinutes(30)
            : TimeSpan.FromMinutes(10);

    private static async Task<BrokerResult> RunAllowlistedProcessAsync(
        string file,
        string[] args,
        BrokerActionId action,
        IReadOnlyDictionary<string, string>? extraEnv,
        Action<string>? onLine,
        CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = file,
            WorkingDirectory = OperatingSystem.IsWindows() ? Environment.SystemDirectory : "/",
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (var a in args) psi.ArgumentList.Add(a);
        if (extraEnv is not null)
        {
            foreach (var kv in extraEnv)
            {
                psi.Environment[kv.Key] = kv.Value;
            }
        }

        var output = new StringBuilder();
        var truncated = false;
        var sync = new object();
        var outEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errEof = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        void HandleLine(string? line)
        {
            if (line is null) return;
            var clean = SecretRedactor.Redact(line);
            lock (sync)
            {
                if (!truncated)
                {
                    if (output.Length + clean.Length + 2 <= MaxRetainedOutputChars)
                    {
                        output.AppendLine(clean);
                    }
                    else
                    {
                        output.AppendLine("[output truncated]");
                        truncated = true;
                    }
                }
            }
            onLine?.Invoke(clean);
        }

        try
        {
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new BrokerResult
                {
                    Succeeded = false,
                    ExitCode = 4,
                    Summary = $"Failed to start {file}.",
                    RedactedOutput = string.Empty
                };
            }

            try { proc.StandardInput.Close(); }
            catch (IOException) { /* Quiet: the program already closed it */ }

            proc.OutputDataReceived += (_, e) =>
            {
                if (e.Data is null) { outEof.TrySetResult(true); return; }
                HandleLine(e.Data);
            };
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data is null) { errEof.TrySetResult(true); return; }
                HandleLine(e.Data);
            };
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(GetActionTimeout(action));

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                // Wait boundedly for stdout/stderr EOF so detached grandchildren do not deadlock WaitForExit()
                await Task.WhenAny(Task.WhenAll(outEof.Task, errEof.Task), Task.Delay(2000, CancellationToken.None)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException) { HandleLine($"The program could not be stopped: {ex.Message}"); }
                try
                {
                    using var cleanupCts = new CancellationTokenSource(2000);
                    await proc.WaitForExitAsync(cleanupCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { HandleLine("The program was still running 2 seconds after it was told to stop."); }
                try
                {
                    proc.CancelOutputRead();
                    proc.CancelErrorRead();
                }
                catch (InvalidOperationException) { /* Quiet: its output was not being read any more */ }

                string snapshot;
                lock (sync) snapshot = output.ToString();

                var wasUserCancel = ct.IsCancellationRequested;
                return new BrokerResult
                {
                    Succeeded = false,
                    ExitCode = wasUserCancel ? 1223 : 1460,
                    Summary = wasUserCancel
                        ? $"{action} cancelled by user."
                        : $"{action} timed out after {GetActionTimeout(action).TotalMinutes.ToString(CultureInfo.InvariantCulture)} minutes.",
                    RedactedOutput = snapshot
                };
            }

            string redacted;
            lock (sync) redacted = output.ToString();

            return new BrokerResult
            {
                Succeeded = proc.ExitCode == 0,
                ExitCode = proc.ExitCode,
                Summary = proc.ExitCode == 0
                    ? $"{action} completed successfully."
                    : $"{action} exited with code {proc.ExitCode}.",
                RedactedOutput = redacted
            };
        }
        catch (Exception ex)
        {
            var redacted = SecretRedactor.Redact(ex.Message);
            return new BrokerResult
            {
                Succeeded = false,
                ExitCode = 5,
                Summary = $"Execution error: {redacted}",
                RedactedOutput = redacted
            };
        }
    }
}
