using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32;

namespace LocalGuard.Platform.Uninstall;

/// <summary>Writes a registry key with everything below it to a file, and back.</summary>
[SupportedOSPlatform("windows")]
internal static class RegistryKeyBackup
{
    private const int DeepestLevel = 32;

    internal sealed class SavedValue
    {
        public string Name { get; set; } = string.Empty;
        public RegistryValueKind Kind { get; set; }
        public string? Text { get; set; }
        public string[]? Texts { get; set; }
        public long? Number { get; set; }
        public byte[]? Bytes { get; set; }
    }

    internal sealed class SavedKey
    {
        public string Name { get; set; } = string.Empty;
        public List<SavedValue> Values { get; set; } = [];
        public List<SavedKey> Keys { get; set; } = [];
    }

    /// <summary>Saves the key and only then deletes it.</summary>
    public static void MoveToFile(RegistryKey parent, string path, string file)
    {
        SavedKey saved;
        using (var key = parent.OpenSubKey(path) ?? throw new IOException("The key is no longer there.")) saved = Read(key, path, 0);
        File.WriteAllText(file, JsonSerializer.Serialize(saved));
        try
        {
            parent.DeleteSubKeyTree(path);
        }
        catch
        {
            // Some of it may be gone already, so everything is written back
            Write(parent, path, saved);
            File.Delete(file);
            throw;
        }
    }

    public static void Restore(RegistryKey parent, string path, string file)
    {
        using (var existing = parent.OpenSubKey(path))
        {
            if (existing is not null) throw new IOException("The app has made new settings since. They were not replaced.");
        }

        var saved = JsonSerializer.Deserialize<SavedKey>(File.ReadAllText(file)) ?? throw new IOException("The saved settings cannot be read.");
        try
        {
            Write(parent, path, saved);
        }
        catch
        {
            // Half of the settings would look like new ones of the app and block the next try
            parent.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
            throw;
        }
    }

    private static SavedKey Read(RegistryKey key, string name, int level)
    {
        if (level > DeepestLevel) throw new IOException("The settings are nested too deep to be saved.");
        var saved = new SavedKey { Name = name };
        saved.Values.AddRange(key.GetValueNames().Select(v => ReadValue(key, v)));
        foreach (var child in key.GetSubKeyNames())
        {
            using var inner = key.OpenSubKey(child) ?? throw new IOException("A part of the settings cannot be read.");
            saved.Keys.Add(Read(inner, child, level + 1));
        }

        return saved;
    }

    private static void Write(RegistryKey parent, string path, SavedKey saved)
    {
        using var key = parent.CreateSubKey(path);
        foreach (var value in saved.Values) WriteValue(key, value);
        foreach (var child in saved.Keys) Write(key, child.Name, child);
    }

    public static SavedValue ReadValue(RegistryKey key, string name)
    {
        var kind = key.GetValueKind(name);
        var data = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return kind switch
        {
            RegistryValueKind.String or RegistryValueKind.ExpandString => new SavedValue { Name = name, Kind = kind, Text = (string?)data },
            RegistryValueKind.MultiString => new SavedValue { Name = name, Kind = kind, Texts = (string[]?)data },
            RegistryValueKind.DWord => new SavedValue { Name = name, Kind = kind, Number = (int?)data },
            RegistryValueKind.QWord => new SavedValue { Name = name, Kind = kind, Number = (long?)data },
            RegistryValueKind.Binary or RegistryValueKind.None => new SavedValue { Name = name, Kind = kind, Bytes = data as byte[] ?? [] },
            _ => throw new IOException("The settings hold a kind of value that could not be put back.")
        };
    }

    public static void WriteValue(RegistryKey key, SavedValue value)
    {
        object data = value.Kind switch
        {
            RegistryValueKind.MultiString => value.Texts ?? [],
            RegistryValueKind.DWord => (int)(value.Number ?? 0),
            RegistryValueKind.QWord => value.Number ?? 0,
            RegistryValueKind.Binary or RegistryValueKind.None => value.Bytes ?? [],
            _ => value.Text ?? string.Empty
        };
        key.SetValue(value.Name, data, value.Kind);
    }
}
