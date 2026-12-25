using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;

namespace LocalGuard.Core.Reports;

public static partial class TodoList
{
    private const int MostSingleUpdates = 5;
    private const double LikelyAttack = 0.1;
    private const string NoMoreFixes = "NO-MORE-FIXES";

    /// <summary>Whether a hole can wait. Home, the reports and the Updates page all go by this.</summary>
    public static TodoUrgency UrgencyOf(VulnerabilityAdvisoryMatch hole)
    {
        ArgumentNullException.ThrowIfNull(hole);
        return hole.ExploitedCveIds.Count > 0 || hole.Severity == FindingSeverity.Critical || hole.AttackLikelihood >= LikelyAttack ? TodoUrgency.FixNow : TodoUrgency.FixSoon;
    }

    /// <summary>Known security holes and waiting updates. An update that closes a hole is only mentioned with the hole.</summary>
    private sealed class UpdateAdvice(DeviceScanSnapshot scan, MaintenancePlan? plan)
    {
        private static readonly GuidePlace All = GuidePlace.To(AppGuide.Get("UpdateAll"));
        private readonly HashSet<PendingUpdateItem> _mentioned = [];

        /// <summary>The list with this update. Every list has the same button.</summary>
        private static GuidePlace PlaceOf(PendingUpdateItem update) => new(ScreenNames.Updates, UpdateGroup.Of(update).Name, AppGuide.Get("UpdateThis"));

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
                if (group.Key.Id != "UpdateThis" || group.Count() <= MostSingleUpdates)
                {
                    foreach (var item in group) yield return item;
                    continue;
                }

                yield return group.First() with
                {
                    Id = $"holes.{group.Key.Urgency}", Icon = TodoIcon.Danger, Title = $"Update {group.Count()} apps",
                    Why = "The new versions close known security holes.", AppName = null, Version = string.Empty,
                    Things = [.. group.Select(i => new TodoThing(i.AppName!, i.Version))],
                    Steps = StepsTo(All, null), Place = All, RowName = null, RowDetail = null, Updates = [.. group.SelectMany(i => i.Updates)]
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
                Id = $"advisory.{hole.AdvisoryId}.{name}", About = ScreenNames.Security,
                Urgency = UrgencyOf(hole),
                Icon = TodoIcon.Danger, Title = hole.CveIds.Count == 0 ? $"{name} has a known hole" : $"{name} has {Words.Count(hole.CveIds.Count, "known hole")}",
                AppName = name, Version = name.Contains(hole.InstalledVersion, StringComparison.OrdinalIgnoreCase) ? string.Empty : hole.InstalledVersion, Things = TodoThings.Of(hole),
                Reason = isAttacked ? "Attackers use a hole in it" : hole.CveIds.Count == 1 ? "It has a known security hole" : "It has known security holes",
                Why = isAttacked ? $"Attackers already use a hole in this version. {hole.Summary}" : hole.Summary,
                Steps = [], Note = "Files and settings stay as they are.", RowName = name
            };

            if (hole.IsWindowsItself)
            {
                return item with
                {
                    Icon = TodoIcon.Windows, AppName = null, Title = "Install the Windows updates", Place = GuidePlace.To(AppGuide.Get("InstallWindowsUpdates")), RowName = null,
                    Steps = StepsTo(GuidePlace.To(AppGuide.Get("InstallWindowsUpdates")), null), Note = "Windows may ask for a restart afterwards."
                };
            }

            if (hole.AdvisoryId == NoMoreFixes)
            {
                return item with
                {
                    Icon = TodoIcon.Danger, Title = twins.Count == 1 ? $"Replace {name}" : $"Replace {name} and {twins.Count - 1} more", Reason = "It gets no more security fixes",
                    Things = twins.Count == 1 ? [] : [.. twins.Select(t => new TodoThing(t.ProductName, t.InstalledVersion))],
                    Place = GuidePlace.To(AppGuide.Get("Uninstall")), RowDetail = hole.InstalledVersion, Note = hole.Remediation,
                    Steps = [.. StepsTo(GuidePlace.To(AppGuide.Get("Uninstall")), name)]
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
                return item with { Title = $"Update {name}", Place = GuidePlace.To(maker), Steps = StepsTo(GuidePlace.To(maker), name), Note = $"Follow the window of the installer. {maker.Undo}" };
            }

            // Without a look at the internet nobody knows yet whether there is an update
            return scan.Updates.OnlineChecksPerformed
                ? item with { Steps = [$"Get {(hole.FixedInVersion is { Length: > 0 } version ? $"version {version} or newer" : "the newest version")} from its maker's own web page.", $"Click {ButtonNames.ScanPc} in LocalGuard to check."], RowName = null, Note = string.Empty }
                : item with { Place = GuidePlace.To(AppGuide.Get("LookForUpdates")), LastButton = AppGuide.Get("UpdateThis"), Steps = [.. StepsTo(GuidePlace.To(AppGuide.Get("LookForUpdates")), null), $"Click {ButtonNames.Update} beside {name}."], Note = hole.Remediation, RowName = null };
        }

        private TodoItem WithUpdate(TodoItem item, PendingUpdateItem update)
        {
            var change = $"{update.CurrentVersion} → {update.AvailableVersion}";
            var row = item with { Title = $"Update {item.AppName}", RowName = update.Name, RowDetail = change, Version = change };
            var decision = plan?.Items.Find(i => i.Update.Id == update.Id && i.Update.Source == update.Source);
            if (decision is null or { Disposition: PlanItemDisposition.WillUpdate })
            {
                return row with { Place = PlaceOf(update), Steps = StepsTo(PlaceOf(update), update.Name), Updates = [update] };
            }

            var entry = decision.Disposition == PlanItemDisposition.NeedsFreshInstall ? GuidePlace.To(AppGuide.Get("Uninstall")) : PlaceOf(update);
            return row with { Place = entry, Steps = StepsTo(entry, update.Name), Note = $"Why LocalGuard does not install it by itself: {decision.Reason}" };
        }

        public IEnumerable<TodoItem> Others()
        {
            var others = scan.Updates.PendingUpdates.Where(u => !_mentioned.Contains(u) && !u.Source.Equals(UpdateHoldRules.DriverSource, StringComparison.OrdinalIgnoreCase)).ToList();
            var held = others.Where(u => plan?.Items.Find(i => i.Update.Id == u.Id && i.Update.Source == u.Source) is { Disposition: not PlanItemDisposition.WillUpdate }).ToList();
            var ready = others.Except(held).ToList();
            if (ready.Count == 0) yield break;
            yield return new TodoItem
            {
                Id = "updates.pending", Urgency = TodoUrgency.FixSoon, Icon = TodoIcon.Update,
                Title = $"Install {ready.Count} {(_mentioned.Count > 0 ? "more " : string.Empty)}update{(ready.Count == 1 ? string.Empty : "s")}",
                Reason = "New versions fix errors and holes",
                Why = ready.Count == 1 ? "A new version is waiting." : "New versions are waiting.", Things = [.. ready.Select(TodoThings.Of)],
                Steps = StepsTo(All, null),
                Note = held.Count == 0 ? "Files and settings stay as they are." : $"{held.Count} more {(held.Count == 1 ? "is" : "are")} held back. The page of each one says why.",
                Place = All, Updates = ready
            };
        }
    }
}
