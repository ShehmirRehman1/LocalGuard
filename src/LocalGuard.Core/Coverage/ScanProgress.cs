namespace LocalGuard.Core.Coverage;

/// <summary>One check of a running scan.</summary>
/// <param name="Outcome">Counts once the check is done.</param>
/// <param name="Found">How many things it read, when it counts something.</param>
public sealed record ScanStep(string Id, string Title, string Area, bool IsRunning, bool IsDone, CheckOutcome Outcome, int? Found);

/// <summary>What a running scan has done so far, check by check.</summary>
public sealed record ScanProgress(IReadOnlyList<ScanStep> Steps)
{
    public int Percent => Steps.Count == 0 ? 0 : Steps.Count(s => s.IsDone) * 100 / Steps.Count;

    /// <summary>The package managers that are on this PC and are asked for updates.</summary>
    public IEnumerable<ScanStep> Sources => Steps.Where(s => s.Id.StartsWith(ScanCheckCatalog.UpdatePrefix, StringComparison.Ordinal) && !(s.IsDone && s.Outcome is CheckOutcome.NotApplicable or CheckOutcome.Skipped));
}
