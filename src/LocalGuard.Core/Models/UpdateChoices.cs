namespace LocalGuard.Core.Models;

/// <summary>Which updates the user wants.</summary>
public enum UpdateScope
{
    Everything = 0,
    SecurityOnly = 1
}

/// <summary>What LocalGuard updates. Waiting days, pins, skipped versions and exclusions are settings of their own.</summary>
/// <param name="Scope">All updates, or only those that fix security.</param>
/// <param name="IncludePreviews">Also take versions their makers do not call finished.</param>
public sealed record UpdateChoices(UpdateScope Scope = UpdateScope.Everything, bool IncludePreviews = false)
{
    /// <summary>The choices in plain words, for logs and reports.</summary>
    public override string ToString() =>
        (Scope == UpdateScope.SecurityOnly ? "only security fixes" : "everything") + (IncludePreviews ? ", with preview versions" : string.Empty);
}
