using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using LocalGuard.Core.Models;

namespace LocalGuard.Broker;

/// <summary>How programs are started with administrator rights, how long they may run, and what their exit code means.</summary>
internal static class ElevatedProcess
{
    // Windows installers and Chocolatey: 3010 = restart needed, 1641 = restart has begun. WinGet has its own numbers for the same.
    private static readonly HashSet<int> DoneButRestartNeeded = [3010, 1641, unchecked((int)0x8A150109), unchecked((int)0x8A15010B)];

    // These let any program of the user put its own code into a program that is started later
    private static readonly string[] CodeLoadingPrefixes = ["COR_", "CORECLR_", "COMPLUS_", "DOTNET_"];

    /// <summary>An installer that is stopped halfway can leave a broken app, so the limit is only there for one that hangs for good.</summary>
    public static TimeSpan TimeLimit(BrokerActionId action) => action switch
    {
        BrokerActionId.WindowsUpdateInstall or BrokerActionId.WindowsDriverInstall => TimeSpan.FromHours(3),
        BrokerActionId.DefenderQuickScan or BrokerActionId.OptimizeSystemDrive => TimeSpan.FromHours(2),
        BrokerActionId.DismRestoreHealth or BrokerActionId.DismScanHealth or BrokerActionId.DismStartComponentCleanup
            or BrokerActionId.RemovePreviousWindows or BrokerActionId.SfcScanNow or BrokerActionId.SfcVerifyOnly
            or BrokerActionId.WslUpdate or BrokerActionId.WslDistroUpdate or BrokerActionId.MacSoftwareUpdateInstall => TimeSpan.FromHours(1),
        _ => IsPackageWork(action) ? TimeSpan.FromHours(1) : TimeSpan.FromMinutes(10)
    };

    public static (bool Succeeded, string Summary) Judge(BrokerActionId action, int exitCode)
    {
        if (exitCode == 0) return (true, $"{action} completed successfully.");
        if (DoneButRestartNeeded.Contains(exitCode) && (IsPackageWork(action) || action.ToString().StartsWith("Dism", StringComparison.Ordinal)))
        {
            return (true, $"{action} completed. Restart the PC to finish it.");
        }

        return (false, $"{action} exited with code {exitCode.ToString(CultureInfo.InvariantCulture)}.");
    }

    public static ProcessStartInfo StartInfo(string file, IEnumerable<string> args)
    {
        // The Windows file check always answers in UTF-16
        var encoding = Path.GetFileName(file).Equals("sfc.exe", StringComparison.OrdinalIgnoreCase) ? Encoding.Unicode : Encoding.UTF8;
        var start = new ProcessStartInfo
        {
            FileName = file,
            WorkingDirectory = OperatingSystem.IsWindows() ? Environment.SystemDirectory : "/",
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = encoding,
            StandardErrorEncoding = encoding
        };
        foreach (var name in start.Environment.Keys.Where(k => CodeLoadingPrefixes.Any(p => k.StartsWith(p, StringComparison.OrdinalIgnoreCase))).ToList()) start.Environment.Remove(name);
        start.Environment["WSL_UTF8"] = "1";

        var protectModules = OperatingSystem.IsWindows() && Path.GetFileName(file) is { } name1 && (name1.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || name1.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase));
        var isScript = false;
        foreach (var arg in args)
        {
            start.ArgumentList.Add(protectModules && isScript ? OnlyProtectedModules(file) + arg : arg);
            isScript = arg.Equals("-Command", StringComparison.Ordinal);
        }

        return start;
    }

    /// <summary>
    /// PowerShell looks for commands in the user's Documents folder first. Any program of the user can write there, so as administrator
    /// only the folders that administrators own are used. PowerShell sets its own list at the start, so the script has to replace it.
    /// </summary>
    private static string OnlyProtectedModules(string file)
    {
        var folders = $"{Path.GetDirectoryName(file)}\\Modules";
        if (Path.GetFileName(file).Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase)) folders = $"{Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "Modules")};{folders}";
        return $"$env:PSModulePath = '{folders.Replace("'", "''", StringComparison.Ordinal)}'; ";
    }

    /// <summary>Everyone may create folders in ProgramData, but nobody except an administrator can give a file to the administrators.</summary>
    [SupportedOSPlatform("windows")]
    public static bool BelongsToAdministrators(string file)
    {
        if (!File.Exists(file) || BrokerProgramHelpers.HasReparsePointInPath(file)) return false;
        return IsProtected(new FileInfo(file).GetAccessControl()) && IsProtected(new DirectoryInfo(Path.GetDirectoryName(file)!).GetAccessControl());

        static bool IsProtected(System.Security.AccessControl.FileSystemSecurity security) =>
            security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner &&
            (owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.Value.Equals("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", StringComparison.Ordinal));
    }

    private static bool IsPackageWork(BrokerActionId action)
    {
        var name = action.ToString();
        return name.EndsWith("Package", StringComparison.Ordinal) || name.EndsWith("Module", StringComparison.Ordinal);
    }
}
