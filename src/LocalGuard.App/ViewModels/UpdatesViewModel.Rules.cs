using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Platform;

namespace LocalGuard.App.ViewModels;

/// <summary>What a person chose for the updates of one app.</summary>
public enum UpdateRule
{
    AsUsual,
    SkipVersion,
    StayAtVersion,
    Never
}

/// <param name="Version">The skipped version or the one to stay at. Empty for the other rules.</param>
public sealed record AppRule(string Source, string Id, UpdateRule Rule, string Version);

/// <summary>Apps that get fewer updates, or none, and the updated ones whose old version can come back.</summary>
public sealed partial class UpdatesViewModel
{
    public IReadOnlyList<AppRule> Rules { get; private set; } = [];

    /// <summary>What was updated here, newest first.</summary>
    public IReadOnlyList<PackageRollbackRecord> History { get; private set; } = [];

    private void ReadRules()
    {
        Rules =
        [
            .. _db.GetExcludedPackageIds().Select(id => new AppRule(string.Empty, id, UpdateRule.Never, string.Empty)),
            .. _db.GetPinnedPackages().Select(p => new AppRule(p.Source, p.PackageId, UpdateRule.StayAtVersion, p.PinnedVersion)),
            .. _db.GetSkippedVersions().Select(s => new AppRule(s.Source, s.PackageId, UpdateRule.SkipVersion, s.SkippedVersion))
        ];
        History = _db.GetRecentRollbackRecords(30);
    }

    /// <summary>The strictest rule for this app, or null.</summary>
    public AppRule? RuleOf(string source, string id) => Rules.FirstOrDefault(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase) && (r.Source.Length == 0 || r.Source.Equals(source, StringComparison.OrdinalIgnoreCase)));

    /// <param name="installed">The version that is here now.</param>
    /// <param name="offered">The version to skip, or null when none is waiting.</param>
    public void SetRule(string source, string id, UpdateRule rule, string installed, string? offered)
    {
        if (string.IsNullOrWhiteSpace(id)) return;
        _db.SetExcludedPackageIds(_db.GetExcludedPackageIds().Where(x => !x.Equals(id, StringComparison.OrdinalIgnoreCase)));
        foreach (var old in Rules.Where(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase)))
        {
            if (old.Rule == UpdateRule.StayAtVersion) _db.UnpinPackage(old.Source, old.Id);
            else if (old.Rule == UpdateRule.SkipVersion) _db.ClearSkippedVersion(old.Source, old.Id);
        }

        if (rule == UpdateRule.Never) _db.SetExcludedPackageIds([.. _db.GetExcludedPackageIds(), id]);
        else if (rule == UpdateRule.StayAtVersion) _db.PinPackage(new PinnedPackageRecord { Source = source, PackageId = id, PinnedVersion = installed, Reason = "Chosen in LocalGuard" });
        else if (rule == UpdateRule.SkipVersion && offered is not null) _db.SkipPackageVersion(new SkippedVersionRecord { Source = source, PackageId = id, SkippedVersion = offered });
        _helpers.PinsChanged();
        RebuildPlan();
    }

    public IReadOnlyList<string> SourcesLeftOut => _db.GetUpdateSourcesLeftOut();

    public void UseSource(string id, bool use)
    {
        var others = SourcesLeftOut.Where(s => !s.Equals(id, StringComparison.OrdinalIgnoreCase));
        _db.SetUpdateSourcesLeftOut(use ? others : others.Append(id));
        RebuildPlan();
    }

    public async Task GoBackAsync(PackageRollbackRecord record)
    {
        var agreed = await _shell.Confirm(new ActionConfirmationSpec
        {
            Title = $"Go back to {record.PackageName} {record.PreviousVersion}?",
            Target = $"{record.NewVersion} → {record.PreviousVersion}",
            Safety = SafetyClassification.PotentiallyDisruptive,
            WhatChanges = "The version from before the update is installed again. It misses the security fixes of the new one.",
            WhatStaysUntouched = "Other apps and your files stay as they are.",
            ElevationNote = "Windows may ask for permission once.",
            AdminPromptNote = AdminPrompt.ForHelper(onlyIfNeeded: true),
            UndoNote = "Update the app again.",
            ConfirmVerb = "Go Back"
        });
        if (!agreed || !_shell.TryBegin()) return;
        _shell.Say($"Going back to {record.PackageName} {record.PreviousVersion}…");
        try
        {
            var (succeeded, message) = await _helpers.GoBack(record);
            _shell.HistoryChanged();
            if (succeeded) await _shell.Rescan();
            _shell.Notify(message, succeeded ? ToastSeverity.Success : ToastSeverity.Error);
        }
        catch (Exception ex)
        {
            RunContext.Log.Error("Updates", "Going back failed", ex);
            _shell.Notify($"Going back to {record.PackageName} {record.PreviousVersion} failed: {ex.Message}", ToastSeverity.Error);
        }
        finally
        {
            RebuildPlan();
            _shell.End();
        }
    }
}
