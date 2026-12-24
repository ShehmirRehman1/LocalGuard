using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32;

namespace LocalGuard.Platform.Uninstall;

/// <summary>What Windows remembers about how to run one program for this account. The path of the program is the name of each value.</summary>
internal static class CompatibilitySettings
{
    /// <summary>The compatibility mode the person chose, and what Windows noted itself.</summary>
    public static readonly string[] Keys =
    [
        @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store"
    ];

    /// <summary>Saves the values of one program and only then deletes them.</summary>
    [SupportedOSPlatform("windows")]
    public static void MoveToFile(RegistryKey parent, string program, string file)
    {
        var saved = new List<RegistryKeyBackup.SavedKey>();
        foreach (var path in Keys)
        {
            using var key = parent.OpenSubKey(path);
            if (key?.GetValue(program) is not null) saved.Add(new RegistryKeyBackup.SavedKey { Name = path, Values = [RegistryKeyBackup.ReadValue(key, program)] });
        }

        if (saved.Count == 0) throw new IOException("The setting is no longer there.");
        File.WriteAllText(file, JsonSerializer.Serialize(saved));
        foreach (var path in saved.Select(s => s.Name))
        {
            using var key = parent.OpenSubKey(path, writable: true);
            key?.DeleteValue(program, throwOnMissingValue: false);
        }
    }

    [SupportedOSPlatform("windows")]
    public static void Restore(RegistryKey parent, string file)
    {
        var saved = JsonSerializer.Deserialize<List<RegistryKeyBackup.SavedKey>>(File.ReadAllText(file)) ?? throw new IOException("The saved setting cannot be read.");
        if (saved.Exists(s => !Keys.Contains(s.Name))) throw new IOException("The saved setting belongs somewhere else.");
        foreach (var key in saved)
        {
            using var existing = parent.OpenSubKey(key.Name);
            if (key.Values.Exists(v => existing?.GetValue(v.Name) is not null)) throw new IOException("Windows has a newer setting for this program. It was not replaced.");
        }

        foreach (var key in saved)
        {
            using var target = parent.CreateSubKey(key.Name);
            foreach (var value in key.Values) RegistryKeyBackup.WriteValue(target, value);
        }
    }
}
