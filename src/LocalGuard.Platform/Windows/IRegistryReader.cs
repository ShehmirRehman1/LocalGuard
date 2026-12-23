using System.Runtime.Versioning;
using System.Security;
using LocalGuard.Core.Logging;
using Microsoft.Win32;

namespace LocalGuard.Platform.Windows;

public enum RegistryArea
{
    Machine,
    User
}

/// <summary>Read-only view of the registry, so the rules built on it can be tested without touching a real one.</summary>
public interface IRegistryReader
{
    object? GetValue(RegistryArea area, string path, string name);
    IReadOnlyList<string> GetValueNames(RegistryArea area, string path);
    IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsRegistryReader(ILocalGuardLogger logger) : IRegistryReader
{
    public object? GetValue(RegistryArea area, string path, string name) =>
        Read<object?>(area, path, key => key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames), null);

    public IReadOnlyList<string> GetValueNames(RegistryArea area, string path) => Read<IReadOnlyList<string>>(area, path, key => key.GetValueNames(), []);

    public IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path) => Read<IReadOnlyList<string>>(area, path, key => key.GetSubKeyNames(), []);

    private T Read<T>(RegistryArea area, string path, Func<RegistryKey, T> read, T whenMissing)
    {
        try
        {
            using var key = (area == RegistryArea.Machine ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(path);
            return key is null ? whenMissing : read(key);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            logger.Warn("Registry", $"Could not read {area} {path}", ex);
            return whenMissing;
        }
    }
}
