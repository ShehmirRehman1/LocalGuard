using System.Globalization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Broker;

/// <summary>Builds the one fixed command for a protection change. Requests are validated before they get here.</summary>
internal static class ProtectionCommands
{
    public static (string File, string[] Args) Build(BrokerActionId action, string id, string? previous, string systemFolder)
    {
        if (ProtectionCatalog.ValidateChange(id, previous) is { } problem) throw new ArgumentException(problem, nameof(id));
        if ((action == BrokerActionId.ProtectionUndo) != (previous is not null)) throw new ArgumentException("Only an undo carries a previous value.", nameof(previous));

        var setting = ProtectionCatalog.Find(id)!;
        var value = previous == ProtectionCatalog.NotSet
            ? null
            : (previous is null ? setting.OnValue : int.Parse(previous, NumberStyles.None, CultureInfo.InvariantCulture)).ToString(CultureInfo.InvariantCulture);

        if (setting.IsDefenderPreference)
        {
            // Every part comes from the catalog in this program. Of the request, only a checked number gets in.
            var command = setting.AttackRule.Length == 0 ? $"Set-MpPreference -{setting.ValueName} {value}"
                : value is null ? $"Remove-MpPreference -{setting.ValueName}_Ids {setting.AttackRule}"
                : $"Add-MpPreference -{setting.ValueName}_Ids {setting.AttackRule} -{setting.ValueName}_Actions {value}";
            return (Path.Combine(systemFolder, "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-Command", command]);
        }

        var key = $@"HKLM\{setting.KeyPath}";
        return (Path.Combine(systemFolder, "reg.exe"), value is null
            ? ["delete", key, "/v", setting.ValueName, "/f"]
            : ["add", key, "/v", setting.ValueName, "/t", "REG_DWORD", "/d", value, "/f"]);
    }
}
