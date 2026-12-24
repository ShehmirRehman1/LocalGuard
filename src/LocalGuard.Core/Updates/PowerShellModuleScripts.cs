namespace LocalGuard.Core.Updates;

/// <summary>The fixed scripts that change a PowerShell module, for the signed-in account and for the administrator helper. The caller checks name and version first.</summary>
public static class PowerShellModuleScripts
{
    // The version that comes with Windows PowerShell does not know -AcceptLicense
    private const string Start = "$ErrorActionPreference = 'Stop'; $more = @{}; if ((Get-Command Install-Module).Parameters.ContainsKey('AcceptLicense')) { $more.AcceptLicense = $true }; ";

    public static string Update(string name) => $"{Start}Update-Module -Name '{Clean(name)}' -Force @more";

    public static string Uninstall(string name) => $"$ErrorActionPreference = 'Stop'; Uninstall-Module -Name '{Clean(name)}' -AllVersions -Force";

    /// <summary>PowerShell always loads the newest version that is there, so the old one is back only when the newer ones are gone.</summary>
    public static string GoBack(string name, string version, bool forEveryone) =>
        $"{Start}Install-Module -Name '{Clean(name)}' -RequiredVersion '{Clean(version)}' -Scope {(forEveryone ? "AllUsers" : "CurrentUser")} -Force -AllowClobber @more; " +
        $"Get-InstalledModule -Name '{Clean(name)}' -AllVersions | Where-Object {{ [version]($_.Version -replace '-.*') -gt [version]'{Clean(version).Split('-')[0]}' }} | Uninstall-Module -Force";

    private static string Clean(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Trim().All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ? value.Trim() : throw new ArgumentException("Only letters, numbers, dots, hyphens and underscores are allowed.", nameof(value));
    }
}
