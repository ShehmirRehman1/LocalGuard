using LocalGuard.Core.Models;
using LocalGuard.Core.Updates;

namespace LocalGuard.Broker;

/// <summary>The WinGet command for each change. Every one names the source, so that a Store that does not answer cannot stop it.</summary>
internal static class WingetCommands
{
    public static string[] Arguments(BrokerActionId action, string id, string? version, string? installerType = null)
    {
        string[] source = ["--exact", "--source", WinGetSource.Of(id)];
        string[] agree = ["--accept-source-agreements", "--accept-package-agreements"];
        return action switch
        {
            BrokerActionId.WingetInstallPackage => string.IsNullOrWhiteSpace(version)
                ? ["install", "--id", id, .. source, .. agree]
                : ["install", "--id", id, "--version", version, .. source, .. agree],
            BrokerActionId.WingetUpgradePackage => ["upgrade", "--id", id, .. source, "--include-unknown", .. agree],
            BrokerActionId.WingetRollbackPackage => ["install", "--id", id, "--version", version!, .. source, "--installer-type", installerType!, "--force", .. agree],
            BrokerActionId.WingetUninstallPackage => ["uninstall", "--id", id, .. source, "--accept-source-agreements"],
            _ => throw new ArgumentOutOfRangeException(nameof(action), action, "This is not a WinGet action.")
        };
    }
}
