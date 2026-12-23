namespace LocalGuard.Core.Updates;

/// <summary>The exact Windows Update searches, shared so that the elevated broker looks for the same updates the app listed.</summary>
public static class WindowsUpdateCriteria
{
    public const string Software = "IsInstalled=0 and Type='Software' and IsHidden=0";

    /// <summary>Includes drivers that Windows itself lists only under "Optional updates".</summary>
    public const string Drivers =
        "(IsInstalled=0 and Type='Driver' and IsHidden=0) or " +
        "(IsInstalled=0 and Type='Driver' and IsHidden=0 and DeploymentAction='OptionalInstallation')";
}
