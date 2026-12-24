using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>The last run of one of Windows' own tools.</summary>
/// <param name="Summary">In one sentence. Empty when there was none.</param>
/// <param name="Output">What Windows printed.</param>
public sealed record ToolRun(DateTimeOffset When, bool Succeeded, string Summary, string Output)
{
    /// <summary>The newest run of every tool. The record of what LocalGuard did is the only memory, so a page never says something else than the record.</summary>
    public static Dictionary<BrokerActionId, ToolRun> ReadAll(LocalGuardDb db)
    {
        ArgumentNullException.ThrowIfNull(db);
        Dictionary<BrokerActionId, ToolRun> runs = [];
        foreach (var record in db.GetLastOfEachAction(BrokerClient.PermissionRefused))
        {
            if (!Enum.TryParse<BrokerActionId>(record.Action, out var tool)) continue;
            var parts = record.Details.Split('\n', 2);
            runs[tool] = new ToolRun(record.TimestampUtc, record.Result == "Succeeded", parts[0].Trim(), parts.Length > 1 ? parts[1].Trim() : string.Empty);
        }

        return runs;
    }
}
