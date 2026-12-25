using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>The question before updates, and what is said afterwards.</summary>
public sealed partial class UpdatesViewModel
{
    private const string DriverUndoNote = "For a driver: Device Manager, the device, Properties, Driver, Roll Back Driver. Or the restore point.";

    private async Task<Question> AskAsync(List<PendingUpdateItem> updates)
    {
        var one = updates.Count == 1 ? updates[0] : null;
        var admins = updates.Count(u => u.SuggestedBrokerAction.HasValue);
        var drivers = updates.Count(u => u.SuggestedBrokerAction == BrokerActionId.WindowsDriverInstall);
        var open = await DescribeOpenAppsAsync(updates);
        return new Question
        {
            Title = one is null ? $"Update {updates.Count} apps?" : drivers == 1 ? $"Install {one.Name}?" : $"Update {one.Name}?",
            Target = one is null ? string.Empty : drivers == 1 ? "Driver from Windows Update" : $"{one.CurrentVersion} → {one.AvailableVersion}",
            Lists = [.. one is null ? [new QuestionList(string.Empty, [.. updates.Select(u => new TodoThing(u.Name, u.AvailableVersion))])] : Array.Empty<QuestionList>(), .. open.Lists],
            WhatChanges = $"{(one is null ? "They get their new versions" : "It gets its new version")}, and LocalGuard checks that it arrived.{(RestorePointFirst && admins > 0 ? " A restore point is made first." : string.Empty)}{open.Text}{DescribeDriverChange(drivers)}{DescribeStartCheck()}",
            Stays = "Your files and settings stay as they are.",
            Permission = DescribeAdminNeed(admins, updates.Count),
            WindowsAsks = admins > 0 ? AdminPrompt.ForHelper() : null,
            Undo = drivers == updates.Count ? DriverUndoNote : $"{AppGuide.PlaceOf(ScreenNames.Activity, TabNames.UpdatedApps)} puts an old version back where that is possible.{(drivers > 0 ? $" {DriverUndoNote}" : string.Empty)}",
            Verb = drivers == 1 && one is not null ? "Install Driver" : "Update"
        };
    }

    private string DescribeDriverChange(int drivers)
    {
        if (drivers == 0) return string.Empty;
        var restore = Scan?.RecoveryInfo.SystemRestoreEnabled == false ? " System Restore is off, so there will be no restore point: save your drivers first, under This PC." : string.Empty;
        return $" {(drivers == 1 ? "A device driver is" : $"{drivers} device drivers are")} replaced with the one Windows Update offers. The screen, sound or network may cut out for a moment.{restore}";
    }

    internal static string DescribeAdminNeed(int admins, int total) =>
        admins == 0 ? "LocalGuard needs no permission for this. An app's own installer may still ask."
        : admins == total ? "Windows asks for permission once."
        : $"Windows asks for permission once, for {admins} of the {total} updates.";

    private static bool IsSucceeded(BatchExecutionItem result) => string.Equals(result.Outcome, "Succeeded", StringComparison.OrdinalIgnoreCase);

    /// <summary>What the message says after one app was updated.</summary>
    internal static (string Headline, string Message, ToastSeverity Severity) DescribeResult(PendingUpdateItem item, BatchExecutionItem result)
    {
        if (result.WentBack) return ($"{item.Name} did not start and got the old version back", result.Details, ToastSeverity.Warning);
        if (string.Equals(result.Outcome, "Failed", StringComparison.OrdinalIgnoreCase)) return ($"Could not update {item.Name}", $"Could not update {item.Name}: {result.Details}", ToastSeverity.Error);
        if (!IsSucceeded(result))
        {
            var isOwnChoice = string.Equals(result.Outcome, "Cancelled", StringComparison.OrdinalIgnoreCase);
            return ($"{item.Name} was not updated", $"{item.Name} was not updated: {result.Details}", isOwnChoice ? ToastSeverity.Info : ToastSeverity.Warning);
        }

        if (result.NeedsRestart) return ($"Restart the PC to finish the update of {item.Name}", $"{item.Name} is updated. Restart the PC to finish it.", ToastSeverity.Warning);
        if (!result.Verified) return ($"Could not confirm the update of {item.Name}", $"{item.Name}: {result.Details}", ToastSeverity.Warning);
        return result.NeedsReopen
            ? ($"Updated {item.Name} to {item.AvailableVersion}", $"Updated {item.Name} to {item.AvailableVersion}. The old version is still running: close it and open it again.", ToastSeverity.Warning)
            : ($"Updated {item.Name} to {item.AvailableVersion}", $"Updated {item.Name} to {item.AvailableVersion}.", ToastSeverity.Success);
    }

    /// <summary>Only a run that leaves nothing to do for the person is simply done.</summary>
    internal static ToastSeverity SeverityOf(BatchExecutionReport report, int unconfirmed) =>
        report.FailedCount > 0 || report.AlsoDone.Exists(s => !s.Succeeded) || report.SkippedCount > 0 || report.CancelledCount > 0 || unconfirmed > 0 || report.SafetyWarnings.Count > 0 || report.Items.Exists(i => i.NeedsRestart || i.NeedsReopen) ? ToastSeverity.Warning : ToastSeverity.Success;

    /// <summary>Only counts. The list of the last updates below it has the names.</summary>
    internal static string BuildBatchSummary(BatchExecutionReport report, int unconfirmed)
    {
        var parts = new List<string>();
        if (report.Items.Count > 0) parts.Add($"{report.SucceededCount} updated");
        if (report.AlsoDone.Count(s => s.Succeeded) is > 0 and var changed) parts.Add($"{Words.Count(changed, "other problem")} fixed");
        if (report.AlsoDone.Count(s => !s.Succeeded) is > 0 and var notDone) parts.Add($"{Words.Count(notDone, "other problem")} not fixed");
        if (unconfirmed > 0) parts.Add($"{unconfirmed} not confirmed");
        if (report.Items.Count(i => i.NeedsReopen) is > 0 and var reopen) parts.Add($"{reopen} to close and open again");
        if (report.Items.Count(i => i.NeedsRestart) is > 0 and var restart) parts.Add($"{restart} to finish by restarting the PC");
        var wentBack = report.Items.Count(i => i.WentBack);
        if (wentBack > 0) parts.Add($"{wentBack} did not start and got the old version back");
        if (report.FailedCount > wentBack) parts.Add($"{report.FailedCount - wentBack} failed");
        if (report.CancelledCount > 0) parts.Add($"{report.CancelledCount} canceled");
        if (report.DeferredCount > 0) parts.Add($"{report.DeferredCount} paused");
        if (report.SkippedCount > 0) parts.Add($"{report.SkippedCount} not updated");
        if (report.LeftForLaterCount > 0) parts.Add($"{report.LeftForLaterCount} left for later");
        var summary = $"{Converters.Details.When(report.CompletedUtc)}: {string.Join(", ", parts)}.";
        return report.SafetyWarnings.Count > 0 ? $"{summary} {string.Join(" ", report.SafetyWarnings)}" : summary;
    }
}
