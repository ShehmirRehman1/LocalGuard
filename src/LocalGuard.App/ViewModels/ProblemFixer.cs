using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>Solves several problems of Home at once: protections and updates, with one question and one permission.</summary>
public sealed class ProblemFixer(UpdatesViewModel updates, SecurityViewModel security)
{
    /// <summary>One switch or tool. Everything else on Home needs a person, a restart or a choice.</summary>
    private sealed record Step(BrokerBatchStep Order, ProtectionSetting? Setting, int? OldValue);

    public static bool CanFix(TodoItem item, DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(scan);
        return item.Updates.Count > 0 || StepsFor(item, scan).Count > 0;
    }

    public async Task FixAsync(IReadOnlyList<TodoItem> problems, DeviceScanSnapshot scan)
    {
        ArgumentNullException.ThrowIfNull(problems);
        // The restore point comes first, so that it is from before all changes
        var steps = problems.SelectMany(p => StepsFor(p, scan)).OrderBy(s => s.Order.Action == BrokerActionId.CreateRestorePoint ? 0 : 1).ToList();
        var keys = problems.SelectMany(p => p.Updates).Select(UpdatesViewModel.KeyOf).ToList();
        await updates.FixAsync(keys, [.. steps.Select(s => s.Order)], waiting => AskAsync(problems, steps, waiting),
            agreed: () =>
            {
                // Saved before the change, so a crash in between can never lose the old value
                foreach (var step in steps.Where(s => s.Setting is not null)) security.Remember(step.Setting!.Id, step.OldValue);
            },
            alsoDone: results =>
            {
                foreach (var step in steps.Where(s => s.Setting is not null && results.Any(r => r.StepId == s.Order.StepId && r is { Succeeded: false, IsAnswerMissing: false }))) security.Forget(step.Setting!.Id);
            });
    }

    private async Task<Question> AskAsync(IReadOnlyList<TodoItem> problems, List<Step> steps, List<PendingUpdateItem> waiting)
    {
        var mayBreak = steps.Where(s => s.Setting is not null).Select(s => new TodoThing($"{s.Setting!.Title}: {s.Setting.MayBreak}", string.Empty)).ToList();
        var hasDoors = steps.Exists(s => s.Order.Action == BrokerActionId.TurnOffFirewallRule);
        var isAdmin = steps.Count > 0 || waiting.Exists(u => u.SuggestedBrokerAction.HasValue);
        (string Text, IReadOnlyList<QuestionList> Lists) open = waiting.Count > 0 ? await updates.DescribeOpenAppsAsync(waiting) : (string.Empty, []);
        return new Question
        {
            Title = $"Fix {problems.Count} problems?",
            WhatChanges = $"LocalGuard solves them one after the other.{open.Text}",
            Lists =
            [
                new QuestionList(string.Empty, [.. problems.Select(p => new TodoThing(p.Title, string.Empty))]),
                .. mayBreak.Count > 0 ? [new QuestionList("What may stop working", mayBreak)] : Array.Empty<QuestionList>(),
                .. open.Lists
            ],
            Stays = "Your files, sign-ins and saved passwords.",
            Permission = isAdmin ? "Windows asks for permission once." : "No permission needed.",
            WindowsAsks = isAdmin ? AdminPrompt.ForHelper() : null,
            Undo = string.Join(' ', new[]
            {
                mayBreak.Count > 0 ? "Each protection has Undo on its page." : null,
                hasDoors ? $"{AppGuide.PlaceOf(ScreenNames.Apps, TabNames.Leftovers)} brings a firewall permission back." : null,
                waiting.Count > 0 ? $"{AppGuide.PlaceOf(ScreenNames.Activity, TabNames.UpdatedApps)} puts an old version back where that is possible." : null
            }.Concat(steps.Where(s => s.Setting is null && s.Order.Action != BrokerActionId.TurnOffFirewallRule).Select(s => AppGuide.UndoOf(s.Order.Action)).Where(u => u?.StartsWith("Not needed", StringComparison.Ordinal) == false)).OfType<string>()),
            Verb = ButtonNames.FixAll
        };
    }

    private static List<Step> StepsFor(TodoItem item, DeviceScanSnapshot scan) => item.Id == "network.doors.gone"
        ? [.. NetworkViewModel.StepsFor(scan.Network.Doors.Where(d => d.IsGone)).Select((s, i) => new Step(new BrokerBatchStep { StepId = $"fix:{item.Id}:{i}", Action = s.Action, TargetId = s.Target, DisplayName = $"Firewall permission of {s.Name}", Reason = "Fix All on Home" }, null, null))]
        : StepFor(item, scan) is { } step ? [step] : [];

    private static Step? StepFor(TodoItem item, DeviceScanSnapshot scan)
    {
        const string aboutChecks = "security.";
        if (item.Id.StartsWith(aboutChecks, StringComparison.Ordinal) && scan.SecurityPosture.Checks.Find(c => c.Id == item.Id[aboutChecks.Length..]) is { } check)
        {
            return check.ProtectionId is { } protection
                ? ProtectionCatalog.Find(protection) is { } setting ? new Step(StepOf(item, BrokerActionId.ProtectionTurnOn, protection), setting, check.CurrentValue) : null
                : check.SuggestedBrokerAction is BrokerActionId.EnableFirewallAllProfiles or BrokerActionId.EnableDefenderPuaProtection or BrokerActionId.EnableLsaRunAsPpl or BrokerActionId.DisableSmbV1 or BrokerActionId.DefenderUpdateSignatures
                    ? new Step(StepOf(item, check.SuggestedBrokerAction.Value, null), null, null)
                    : null;
        }

        return item.Place?.Entry?.Actions is [BrokerActionId.WindowsUpdateInstall or BrokerActionId.CreateRestorePoint] ? new Step(StepOf(item, item.Place.Entry.Actions[0], null), null, null) : null;
    }

    private static BrokerBatchStep StepOf(TodoItem item, BrokerActionId action, string? target) => new() { StepId = $"fix:{item.Id}", Action = action, TargetId = target, DisplayName = item.Title, Reason = "Fix All on Home" };
}
