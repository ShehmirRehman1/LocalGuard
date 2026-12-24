using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Reports;

public static partial class TodoList
{
    private const int MostSingleUpdates = 5;
    private const double LikelyAttack = 0.1;
    private const string NoMoreFixes = "NO-MORE-FIXES";

    /// <summary>Known security holes and waiting updates. An update that closes a hole is only mentioned with the hole.</summary>
    private sealed class UpdateAdvice(DeviceScanSnapshot scan, MaintenancePlan? plan)
    {
        private readonly HashSet<PendingUpdateItem> _mentioned = [];

        public IEnumerable<TodoItem> Holes()
        {
            var items = scan.SecurityPosture.AdvisoryMatches
                .Where(m => m.Confidence == AdvisoryConfidence.High)
                .OrderByDescending(m => m.ExploitedCveIds.Count > 0).ThenByDescending(m => m.Severity).ThenByDescending(m => m.AttackLikelihood ?? 0)
                .GroupBy(m => m.AdvisoryId == NoMoreFixes ? m.Summary + m.Remediation : $"{m.AdvisoryId}|{m.ProductName}", StringComparer.Ordinal)
                .Select(FromHole).ToList();

            // Twenty apps with the same three clicks are one thing to do
            foreach (var group in items.GroupBy(i => (i.Urgency, i.Place?.Entry?.Id)).ToList())
            {
                if (group.Key.Id != "UpdateSelected" || group.Count() <= MostSingleUpdates)
                {
                    foreach (var item in group) yield return item;
                    continue;
                }

                var names = group.Select(i => i.RowName!).ToList();
                yield return group.First() with
                {
                    Id = $"holes.{group.Key.Urgency}", Title = $"Update {names.Count} apps",
                    Why = $"The new versions close known security holes in {string.Join(", ", names)}.",
                    Steps = ["Open Updates.", "Leave these apps ticked.", $"Click {ButtonNames.UpdateSelected}."],
                    RowDetail = $"and {names.Count - 1} more"
                };
            }
        }

        private TodoItem FromHole(IEnumerable<VulnerabilityAdvisoryMatch> group)
        {
            var twins = group.ToList();
            var hole = twins[0];
            var name = hole.ProductName;
            var isAttacked = hole.ExploitedCveIds.Count > 0;
            var item = new TodoItem
            {
                Id = $"advisory.{hole.AdvisoryId}.{name}",
                Urgency = isAttacked || hole.Severity == FindingSeverity.Critical || hole.AttackLikelihood >= LikelyAttack ? TodoUrgency.FixNow : TodoUrgency.FixSoon,
                Icon = TodoIcon.Update, Title = $"Update {name}",
                Reason = isAttacked ? "Attackers use a hole in it" : hole.CveIds.Count == 1 ? "It has a known security hole" : "It has known security holes",
                Why = isAttacked ? $"Attackers already use a hole in this version. {hole.Summary}" : hole.Summary,
                Steps = [], Note = "Files and settings stay as they are.", RowName = name
            };

            if (hole.IsWindowsItself)
            {
                return item with
                {
                    Title = "Install the Windows updates", Place = GuidePlace.To(AppGuide.Get("InstallWindowsUpdates")), RowName = null,
                    Steps = StepsTo(GuidePlace.To(AppGuide.Get("InstallWindowsUpdates")), null, "Select"), Note = "Windows may ask for a restart afterwards."
                };
            }

            if (hole.AdvisoryId == NoMoreFixes)
            {
                return item with
                {
                    Icon = TodoIcon.Remove, Title = $"Replace {name}", Reason = "It gets no more security fixes",
                    Why = twins.Count == 1 ? hole.Summary : $"{hole.Summary} The same is true for {string.Join(", ", twins.Skip(1).Select(t => t.ProductName))}.",
                    Place = GuidePlace.To(AppGuide.Get("Uninstall")), RowDetail = hole.InstalledVersion, Note = hole.Remediation,
                    Steps = [.. StepsTo(GuidePlace.To(AppGuide.Get("Uninstall")), name, "Select")]
                };
            }

            var update = scan.Updates.PendingUpdates.Find(u => u.Id.Equals(hole.PackageId, StringComparison.OrdinalIgnoreCase) || u.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (update is not null)
            {
                _mentioned.Add(update);
                return WithUpdate(item, update);
            }

            if (scan.Updates.FromMakers.Exists(m => m.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                var maker = AppGuide.Get("UpdateFromMaker");
                return item with { Place = GuidePlace.To(maker), Steps = ["Open Updates.", $"Go to Newer at the Maker and find {name}.", "Click Update beside it."], Note = $"Follow the window of the installer. {maker.Undo}" };
            }

            // Without a look at the internet nobody knows yet whether there is an update
            return scan.Updates.OnlineChecksPerformed
                ? item with { Steps = [$"If {name} has a menu, look there for updates, often under Help.", "Otherwise get the newest version from its maker's own web page.", $"Click {ButtonNames.ScanPc} in LocalGuard to check."], Note = hole.Remediation, RowName = null }
                : item with { Place = GuidePlace.To(AppGuide.Get("CheckOnlineForUpdates")), LastButton = AppGuide.Get("UpdateSelected"), Steps = [.. StepsTo(GuidePlace.To(AppGuide.Get("CheckOnlineForUpdates")), null, "Select"), $"Tick {name} and click {ButtonNames.UpdateSelected}."], Note = hole.Remediation, RowName = null };
        }

        private TodoItem WithUpdate(TodoItem item, PendingUpdateItem update)
        {
            var row = item with { RowName = update.Name, RowDetail = $"{update.CurrentVersion} → {update.AvailableVersion}" };
            var decision = plan?.Items.Find(i => i.Update.Id == update.Id && i.Update.Source == update.Source);
            if (decision is null or { Disposition: PlanItemDisposition.WillUpdate })
            {
                var place = GuidePlace.To(AppGuide.Get("UpdateSelected"));
                return row with { Place = place, IsTicked = true, Steps = StepsTo(place, update.Name, "Tick") };
            }

            var entry = GuidePlace.To(AppGuide.Get(decision.Disposition == PlanItemDisposition.NeedsFreshInstall ? "Uninstall" : "UpdateThisPackage"));
            return row with { Place = entry, Steps = StepsTo(entry, update.Name, "Select"), Note = $"Why LocalGuard does not install it by itself: {decision.Reason}" };
        }

        public IEnumerable<TodoItem> Others()
        {
            var others = scan.Updates.PendingUpdates.Where(u => !_mentioned.Contains(u) && !u.Source.Equals(UpdateHoldRules.DriverSource, StringComparison.OrdinalIgnoreCase)).ToList();
            var held = others.Where(u => plan?.Items.Find(i => i.Update.Id == u.Id && i.Update.Source == u.Source) is { Disposition: not PlanItemDisposition.WillUpdate }).ToList();
            var ready = others.Except(held).ToList();
            if (ready.Count == 0) yield break;
            var place = GuidePlace.To(AppGuide.Get("UpdateSelected"));
            yield return new TodoItem
            {
                Id = "updates.pending", Urgency = TodoUrgency.FixSoon, Icon = TodoIcon.Update,
                Title = $"Install {ready.Count} {(_mentioned.Count > 0 ? "more " : string.Empty)}update{(ready.Count == 1 ? string.Empty : "s")}",
                Reason = "New versions fix errors and holes",
                Why = $"Waiting: {string.Join(", ", ready.Take(10).Select(u => u.Name))}{(ready.Count > 10 ? $" and {ready.Count - 10} more" : string.Empty)}.",
                Steps = ["Open Updates.", "Leave the ready ones ticked.", $"Click {ButtonNames.UpdateSelected}."],
                Note = held.Count == 0 ? "Files and settings stay as they are." : $"{held.Count} more {(held.Count == 1 ? "is" : "are")} held back. The reason is beside each one.",
                Place = place, RowName = ready[0].Name, RowDetail = $"{ready[0].CurrentVersion} → {ready[0].AvailableVersion}", IsTicked = true
            };
        }
    }
}
