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
            return (Path.Combine(systemFolder, "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-Command", $"Set-MpPreference -{setting.ValueName} {value}"]);
        }

        var key = $@"HKLM\{setting.KeyPath}";
        return (Path.Combine(systemFolder, "reg.exe"), value is null
            ? ["delete", key, "/v", setting.ValueName, "/f"]
            : ["add", key, "/v", setting.ValueName, "/t", "REG_DWORD", "/d", value, "/f"]);
    }
}
