using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Updates;
using Microsoft.Win32;

namespace LocalGuard.Platform.Adapters;

/// <summary>Drivers from Windows Update only: Microsoft signs and matches them to the device. Never a third-party driver site.</summary>
public sealed class WindowsDriverAdapter(ILocalGuardLogger logger) : WindowsUpdateAgentAdapter(logger)
{
    public const string AdapterId = UpdateHoldRules.DriverSource;

    public override string Id => AdapterId;
    public override string DisplayName => "Windows drivers";
    protected override string Criteria => WindowsUpdateCriteria.Drivers;
    protected override BrokerActionId InstallAction => BrokerActionId.WindowsDriverInstall;

    protected override string? DescribeRestriction() => OperatingSystem.IsWindows() && AreDriversTurnedOff()
        ? "Windows is set not to offer drivers through Windows Update, so driver updates may be missing here."
        : null;

    [SupportedOSPlatform("windows")]
    private bool AreDriversTurnedOff()
    {
        try
        {
            using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate");
            using var searching = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching");
            return policy?.GetValue("ExcludeWUDriversInQualityUpdate") is 1 || searching?.GetValue("SearchOrderConfig") is 0;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            Logger.Warn(Id, "The driver setting could not be read", ex);
            return false;
        }
    }
}
