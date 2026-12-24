using LocalGuard.Core.Models;

namespace LocalGuard.Broker;

/// <summary>The Chocolatey command for each change.</summary>
internal static class ChocolateyCommands
{
    public static string[] Arguments(BrokerActionId action, string id, string? version) => action switch
    {
        BrokerActionId.ChocoInstallPackage => string.IsNullOrWhiteSpace(version)
            ? ["install", id, "-y", "--limit-output"]
            : ["install", id, "--version", version, "-y", "--limit-output"],
        BrokerActionId.ChocoUpgradePackage => ["upgrade", id, "-y", "--limit-output"],
        BrokerActionId.ChocoRollbackPackage => ["upgrade", id, "--version", version!, "--allow-downgrade", "-y", "--limit-output"],
        BrokerActionId.ChocoUninstallPackage => ["uninstall", id, "-y", "--limit-output"],
        _ => throw new ArgumentOutOfRangeException(nameof(action), action, "This is not a Chocolatey action.")
    };
}
