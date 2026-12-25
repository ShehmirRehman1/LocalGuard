using System.Text.Json;
using System.Text.Json.Nodes;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;

namespace LocalGuard.Core.Reports;

/// <summary>The parts of a report that let an AI guide a person through LocalGuard. The full JSON file and the AI brief both use them.</summary>
internal static class AiGuide
{
    public static JsonArray HowToHelp() => List(HelpRules.Full);

    public static JsonObject Todo(ReportData data) => new()
    {
        ["thingsToFix"] = data.Todo.ToFix,
        ["items"] = new JsonArray([.. data.Todo.Items.Select((item, i) => (JsonNode)new JsonObject
        {
            ["order"] = i + 1,
            ["urgency"] = item.Urgency.ToString(),
            ["title"] = item.Title,
            ["reason"] = item.Reason,
            ["why"] = item.Why,
            ["about"] = item.Things.Count == 0 ? null : List(item.Things.Select(t => t.Detail.Length > 0 ? $"{t.Name}: {t.Detail}" : t.Name)),
            ["where"] = item.Place?.Text ?? "Not in LocalGuard",
            ["button"] = item.MainButton?.Button,
            ["steps"] = List(item.Steps),
            ["goodToKnow"] = item.Note.Length > 0 ? item.Note : null,
            ["windowsAsksForPermission"] = item.MainButton?.Admin.ToString(),
            ["undo"] = item.MainButton?.Undo
        })]),
        ["smallHints"] = List(data.Todo.SmallHints.Select(h => $"{h.Title}. {h.PlainSummary} {h.Recommendation}{(FindingPlaces.For(h, data.Scan.SecurityPosture) is { } place ? $" See {place.Text}." : string.Empty)}"))
    };

    /// <summary>Every page, tab and button. One line for each button, because an AI reads lines well and they are short.</summary>
    public static JsonObject Pages() => new()
    {
        ["howToRead"] = "The pages are in the side menu, in this order. The first tab is open when a page opens.",
        ["pages"] = new JsonArray([Page(ScreenNames.SideMenu, "Always there on the left.", []), .. AppGuide.Screens.Select(s => Page(s.Name, s.Purpose, s.Tabs))])
    };

    private static JsonObject Page(string name, string purpose, IReadOnlyList<GuideTab> tabs)
    {
        var page = new JsonObject
        {
            ["page"] = name,
            ["purpose"] = purpose,
            ["buttons"] = List(AppGuide.Entries.Where(e => e.Screen == name && e.Tab is null).Select(Describe))
        };
        if (tabs.Count == 0) return page;
        page["tabs"] = new JsonArray([.. tabs.Select(t => (JsonNode)new JsonObject
        {
            ["tab"] = t.Name,
            ["purpose"] = t.Purpose,
            ["buttons"] = List(AppGuide.Entries.Where(e => e.Screen == name && e.Tab == t.Name).Select(Describe))
        })]);
        return page;
    }

    private static string Describe(GuideEntry entry)
    {
        var effect = entry.Effect switch { GuideEffect.LooksOnly => string.Empty, GuideEffect.Deletes => " Deletes something.", _ => " Changes something." };
        var permission = entry.Admin switch { GuideAdmin.Yes => " Windows asks for permission.", GuideAdmin.Maybe => " Windows may ask for permission.", _ => string.Empty };
        return $"{entry.Button}: {entry.Purpose}{effect}{permission}{(entry.Undo is null ? string.Empty : $" To go back: {entry.Undo}")}";
    }

    /// <param name="most">How many of each kind are named, or null for all.</param>
    /// <returns>Null when nobody looked for updates, which is not the same as nothing to decide.</returns>
    public static JsonObject? UpdateDecisions(ReportData data, int? most = null)
    {
        if (data.Plan is not { } plan || !data.Scan.Updates.OnlineChecksPerformed) return null;
        var ready = plan.Items.Where(i => i.Disposition == PlanItemDisposition.WillUpdate).ToList();
        var held = plan.Items.Except(ready).ToList();
        return new JsonObject
        {
            ["chosenInSettings"] = plan.Choices.ToString(),
            ["readyCount"] = ready.Count,
            ["heldBackCount"] = held.Count,
            ["ready"] = List(Cut(ready.Select(Name), most)),
            ["heldBack"] = new JsonArray([.. held.GroupBy(i => i.Reason, StringComparer.Ordinal).Select(g => (JsonNode)new JsonObject
            {
                ["reason"] = g.Key,
                ["count"] = g.Count(),
                ["updates"] = List(Cut(g.Select(Name), most))
            })])
        };

        static string Name(MaintenancePlanItem item) => $"{item.Update.Name} {item.Update.CurrentVersion} → {item.Update.AvailableVersion} ({item.Update.Source})";
    }

    public static JsonObject Coverage(DeviceScanSnapshot scan) => new()
    {
        ["headline"] = scan.Coverage.Headline,
        ["couldNotCheck"] = List(CoverageText.Gaps(scan.Coverage)),
        ["skippedOnPurpose"] = List(CoverageText.Skipped(scan.Coverage)),
        ["limitsOfChecks"] = List(CoverageText.Limits(scan.Coverage)),
        ["neverChecked"] = List(ScanCheckCatalog.NeverChecked),
        ["internetServersContacted"] = List(CoverageText.Contacts(scan))
    };

    public static JsonArray List(IEnumerable<string> lines) => [.. lines.Select(line => (JsonNode)line)];

    private static List<string> Cut(IEnumerable<string> lines, int? most)
    {
        var all = lines.ToList();
        return most is { } limit && all.Count > limit ? [.. all.Take(limit), $"… and {all.Count - limit} more. {AppGuide.LinkTo("SaveEverythingForAi")} has all of them."] : all;
    }
}
