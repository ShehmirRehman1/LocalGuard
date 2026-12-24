using System.Text.RegularExpressions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Updates;

namespace LocalGuard.Broker;

/// <summary>Decides what may be asked of the administrator helper: only listed actions, and only with a target and version of a safe form.</summary>
internal static partial class BrokerRequestRules
{
    // Forbid leading '-', '..', spaces, quotes, and path slashes for standard package IDs
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafePackageIdRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    internal static partial Regex SafeSimpleIdentifierRegex();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._+-]*\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeVersionRegex();

    // softwareupdate labels contain spaces; they are passed as one argument and may never start with '-'
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._ /\-()+:]*\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex SafeMacUpdateLabelRegex();

    public static (bool IsValid, string? Error) ValidateRequest(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ValidateActionAndTarget(request.Action, request.TargetId, request.TargetVersion, request.InstallerType);
    }

    public static (bool IsValid, string? Error) ValidateStep(BrokerBatchStep step)
    {
        ArgumentNullException.ThrowIfNull(step);
        return ValidateActionAndTarget(step.Action, step.TargetId, step.TargetVersion, step.InstallerType);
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
        string? targetVersion,
        string? installerType)
    {
        if (!Enum.IsDefined(action))
        {
            return (false, "Action is not in the BrokerActionId allowlist.");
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

        if (ProgramFolderActions.Handles(action) && ProgramFolderActions.FindProblem(action, targetId, targetVersion) is { } folderProblem) return (false, folderProblem);
        if (NetworkActions.Handles(action) && NetworkActions.FindProblem(action, targetId, targetVersion) is { } networkProblem) return (false, networkProblem);
        if (FirewallRuleActions.Handles(action) && FirewallRuleActions.FindProblem(action, targetId, targetVersion) is { } ruleProblem) return (false, ruleProblem);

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
            if (BrokerSchedule.Parse(targetId) is null)
            {
                return (false, $"{action} TargetId invalid: expected DAILY@HH:mm or WEEKLY:DAY@HH:mm.");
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

        if (action == BrokerActionId.WingetRollbackPackage ? !WinGetInstallerTypes.IsKnown(installerType) : installerType is not null)
        {
            return (false, "Only WingetRollbackPackage takes an installer type, and it requires a known one.");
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
}
