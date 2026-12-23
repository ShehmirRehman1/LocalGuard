using System.Globalization;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Storage;

/// <summary>Remembers what a protection was set to before LocalGuard changed it.</summary>
public sealed partial class LocalGuardDb
{
    public void SaveProtectionUndo(string settingId, int? previousValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(settingId);
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO protection_undo (setting_id, previous_value, changed_utc) VALUES ($id, $value, $now);";
        cmd.Parameters.AddWithValue("$id", settingId);
        cmd.Parameters.AddWithValue("$value", previousValue?.ToString(CultureInfo.InvariantCulture) ?? ProtectionCatalog.NotSet);
        cmd.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture));
        cmd.ExecuteNonQuery();
    }

    /// <summary>The old value, <see cref="ProtectionCatalog.NotSet"/> when there was none, or null when LocalGuard never changed it.</summary>
    public string? GetProtectionUndo(string settingId)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT previous_value FROM protection_undo WHERE setting_id = $id;";
        cmd.Parameters.AddWithValue("$id", settingId);
        return cmd.ExecuteScalar() as string;
    }

    public void RemoveProtectionUndo(string settingId)
    {
        Initialize();
        using var conn = OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM protection_undo WHERE setting_id = $id;";
        cmd.Parameters.AddWithValue("$id", settingId);
        cmd.ExecuteNonQuery();
    }
}
