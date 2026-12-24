using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Adapters;

/// <summary>
/// Finds out which apps are installed only for the signed-in account. Those are updated without administrator
/// permission. Anything that is not certain keeps using the administrator helper.
/// </summary>
public sealed partial class WinGetAdapter
{
    private async Task MarkAccountAppsAsync(List<PendingUpdateItem> items, CancellationToken ct)
    {
        if (items.Count == 0) return;
        var answers = await Task.WhenAll(ListUpgradesAsync("user", ct), ListUpgradesAsync("machine", ct)).ConfigureAwait(false);
        if (answers[0] is { } account && answers[1] is { } everyone)
        {
            MarkAccountApps(items, account, everyone);
            return;
        }

        RunContext.Current?.Check?.Limit("WinGet did not say which apps are installed only for this account, so all of these updates ask for administrator permission.");
    }

    private async Task<List<PendingUpdateItem>?> ListUpgradesAsync(string scope, CancellationToken ct)
    {
        var res = await _winget(["list", "--source", "winget", "--scope", scope, "--upgrade-available", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct).ConfigureAwait(false);
        if (DescribeUpgradeListFailure(res) is not { } failure) return ParseUpgradeTable(res.StdOut, includeTruncatedIds: true);
        Logger.Info(Id, $"The list of apps for scope '{scope}' could not be read: {failure}");
        return null;
    }

    internal static void MarkAccountApps(IEnumerable<PendingUpdateItem> items, IReadOnlyList<PendingUpdateItem> account, IReadOnlyList<PendingUpdateItem> everyone)
    {
        foreach (var item in items)
        {
            var isForAccount = account.Any(a => a.Id.Equals(item.Id, StringComparison.OrdinalIgnoreCase));
            if (!isForAccount || everyone.Any(e => MayBeSameId(e.Id, item.Id))) continue;
            item.RequiresElevation = false;
            item.SuggestedBrokerAction = null;
        }
    }

    // A shortened name in the list for everyone could be this app, and then it needs permission
    private static bool MayBeSameId(string listed, string id)
    {
        if (!HasTruncation(listed)) return listed.Equals(id, StringComparison.OrdinalIgnoreCase);
        var start = listed.Replace("…", string.Empty, StringComparison.Ordinal).Replace("...", string.Empty, StringComparison.Ordinal).Trim();
        return id.StartsWith(start, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<bool> IsOnlyForThisAccountAsync(string packageId, CancellationToken ct)
    {
        var answers = await Task.WhenAll(FindAsync("user"), FindAsync("machine")).ConfigureAwait(false);
        return answers[0] is { Started: true, TimedOut: false, ExitCode: 0 } &&
               answers[1] is { Started: true, TimedOut: false, ExitCode: NoApplicationsFound };

        Task<ProcessRunResult> FindAsync(string scope) =>
            _winget(["list", "--id", packageId, "--exact", "--source", WinGetSource.Of(packageId), "--scope", scope, "--accept-source-agreements", "--disable-interactivity"], AnswerTimeoutMs, ct);
    }

    private async Task<AdapterExecutionResult> RunForThisAccountAsync(string[] args, string label, Action<string>? onOutputLine, CancellationToken ct, bool isInstall = true)
    {
        string[] agreements = isInstall ? ["--accept-package-agreements"] : [];
        var res = await _winget([.. args, .. agreements, "--accept-source-agreements", "--disable-interactivity"], ChangeTimeoutMs, ct).ConfigureAwait(false);
        var result = ToExecutionResult(res, label, onOutputLine);
        if (!res.Started || res.TimedOut || !InstallerExitCodes.NeedsRestart(res.ExitCode)) return result;
        result.Succeeded = true;
        result.Summary = $"{label} completed. Restart the PC to finish it.";
        return result;
    }
}
