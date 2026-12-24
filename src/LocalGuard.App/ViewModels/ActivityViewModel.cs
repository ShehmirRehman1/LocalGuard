using LocalGuard.Core.Diff;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.App.ViewModels;

/// <summary>What changed between two scans, what LocalGuard did, and the saved scans.</summary>
public sealed class ActivityViewModel(LocalGuardDb db)
{
    /// <summary>More than a person ever reads. The reports get all of them.</summary>
    public const int MostActions = 500;

    private (string Old, string New, DeviceScanSnapshot Scan, SnapshotDiff Diff)? _compared;

    public event EventHandler? Changed;

    public DeviceScanSnapshot? Scan { get; private set; }

    /// <summary>What is different since the scan before, or null when there is none.</summary>
    public SnapshotDiff? Changes { get; private set; }
    public IReadOnlyList<AuditRecord> Actions { get; private set; } = [];
    public IReadOnlyList<SavedScan> Scans { get; private set; } = [];

    public void Show(DeviceScanSnapshot scan, SnapshotDiff? changes)
    {
        (Scan, Changes) = (scan, changes);
        ReloadHistory();
    }

    public void ReloadHistory()
    {
        Actions = db.GetRecentAuditEvents(MostActions);
        Scans = db.GetSavedScans();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>An earlier scan and what is different since then. Null when it is no longer there.</summary>
    public (DeviceScanSnapshot Old, SnapshotDiff Diff)? CompareWith(string id)
    {
        if (Scan is not { } latest) return null;
        if (_compared is { } last && last.Old == id && last.New == latest.Id) return (last.Scan, last.Diff);
        if (db.GetSnapshot(id) is not { } old) return null;
        var diff = SnapshotDiffService.Compare(old, latest);
        _compared = (id, latest.Id, old, diff);
        return (old, diff);
    }
}
