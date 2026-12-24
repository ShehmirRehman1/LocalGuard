using System.Text.RegularExpressions;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Core.Uninstall;

namespace LocalGuard.Platform.Adapters;

/// <summary>Puts an older version back with the same kind of installer the app came from.</summary>
public sealed partial class WinGetAdapter
{
    // Every installer that WinGet shows has a fingerprint, in any language. Without a fitting installer there is none.
    [GeneratedRegex(@"\b[0-9a-fA-F]{64}\b", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex FingerprintRegex();

    public override async Task<AdapterExecutionResult> RollbackAsync(
        string packageId,
        string targetVersion,
        IBrokerClient broker,
        Action<string>? onOutputLine,
        CancellationToken ct)
    {
        if (!IsSafePackageId(packageId)) return InvalidTargetResult("WinGet package ID", packageId);
        if (!IsSafeVersion(targetVersion)) return InvalidTargetResult("WinGet version", targetVersion);

        var id = packageId.Trim();
        var version = targetVersion.Trim();
        var (type, problem) = await FindInstallerTypeAsync(id, version, ct).ConfigureAwait(false);
        if (type is null) return new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = $"Nothing was changed. {problem}" };

        if (await IsOnlyForThisAccountAsync(id, ct).ConfigureAwait(false))
        {
            return await RunForThisAccountAsync(["install", "--id", id, "--version", version, "--exact", "--source", WinGetSource.Of(id), "--installer-type", type, "--force"],
                $"Rollback of {id} to {version}", onOutputLine, ct).ConfigureAwait(false);
        }

        return await RunSingleBrokerStepAsync(broker, BrokerActionId.WingetRollbackPackage, id, version, $"Rollback {id} to {version}", $"WinGet rollback {id} -> {version}", onOutputLine, ct, type).ConfigureAwait(false);
    }

    private async Task<(string? Type, string? Problem)> FindInstallerTypeAsync(string id, string version, CancellationToken ct)
    {
        var listed = await _winget(["list", "--id", id, "--exact", "--source", WinGetSource.Of(id), "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (listed is not { Started: true, TimedOut: false, ExitCode: 0 } || ParseList(listed.StdOut) is not { Count: > 0 } rows) return (null, $"WinGet did not say how {id} is installed.");
        if (rows.Count > 1) return (null, $"{id} is installed more than once, so it is not clear which one should go back.");

        var types = _installedPrograms().Where(p => IsListedAs(rows[0], p)).Select(p => WinGetInstallerTypes.ThatReplace(p.UninstallText)).Distinct().ToList();
        if (types is not [{ Count: > 0 } fitting]) return (null, $"Windows does not say clearly how {id} was installed, and another kind of installer would add a second copy.");

        var answers = await Task.WhenAll(fitting.Select(async type => (Type: type, Shown: await _winget(
            ["show", "--id", id, "--exact", "--version", version, "--source", WinGetSource.Of(id), "--installer-type", type, "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false)))).ConfigureAwait(false);
        return Array.Find(answers, a => a.Shown is { Started: true, TimedOut: false, ExitCode: 0 } && FingerprintRegex().IsMatch(a.Shown.StdOut)).Type is { } found
            ? (found, null)
            : (null, $"WinGet has no installer for version {version} that would replace the installed {id}.");
    }

    // WinGet shortens long names in its table
    private static bool IsListedAs(ListedPackage row, RemovableApp program)
    {
        if (!row.Version.Equals(program.Version, StringComparison.OrdinalIgnoreCase)) return false;
        return HasTruncation(row.Name)
            ? program.Name.StartsWith(row.Name.Replace("…", string.Empty, StringComparison.Ordinal).Replace("...", string.Empty, StringComparison.Ordinal).Trim(), StringComparison.OrdinalIgnoreCase)
            : row.Name.Equals(program.Name, StringComparison.OrdinalIgnoreCase);
    }
}
