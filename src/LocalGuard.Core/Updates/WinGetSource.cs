namespace LocalGuard.Core.Updates;

/// <summary>
/// WinGet knows two places for apps. Without a named one it asks both, and when one of them does not answer it installs nothing at all.
/// A named source also makes sure that no other source can hand out an app under the same id.
/// </summary>
public static class WinGetSource
{
    /// <summary>Ids of WinGet's own list always have a dot between maker and app. Ids of the Store never have one.</summary>
    public static string Of(string packageId)
    {
        ArgumentNullException.ThrowIfNull(packageId);
        return packageId.Contains('.', StringComparison.Ordinal) ? "winget" : "msstore";
    }
}
