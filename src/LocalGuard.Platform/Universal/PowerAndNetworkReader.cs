using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Planning;

namespace LocalGuard.Platform.Universal;

/// <summary>Asks Windows whether the PC runs on battery and whether the internet connection is metered. Sends nothing anywhere.</summary>
public static class PowerAndNetworkReader
{
    private const uint Unrestricted = 0x1;
    private const uint FixedPlan = 0x2;
    private const uint PayPerUse = 0x4;
    private const uint OverDataLimit = 0x10000;
    private const uint Roaming = 0x40000;

    public static PowerAndNetworkState Read(ILocalGuardLogger logger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        return OperatingSystem.IsWindows() ? new PowerAndNetworkState(ReadOnBattery(), ReadMetered(logger)) : new PowerAndNetworkState(null, null);
    }

    /// <summary>Reads the NLM_CONNECTION_COST flags; 0 means Windows does not know.</summary>
    internal static bool? IsMetered(uint cost) =>
        (cost & (FixedPlan | PayPerUse | OverDataLimit | Roaming)) != 0 ? true
        : (cost & Unrestricted) != 0 ? false
        : null;

    [SupportedOSPlatform("windows")]
    private static bool? ReadOnBattery() =>
        GetSystemPowerStatus(out var status)
            ? status.AcLineStatus switch { 0 => true, 1 => false, _ => null }
            : null;

    [SupportedOSPlatform("windows")]
    private static bool? ReadMetered(ILocalGuardLogger logger)
    {
        object? manager = null;
        try
        {
            var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B")); // Network List Manager
            manager = type is null ? null : Activator.CreateInstance(type);
            if (manager is not INetworkCostManager costs) return null;
            costs.GetCost(out var cost, IntPtr.Zero);
            return IsMetered(cost);
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or UnauthorizedAccessException)
        {
            logger.Warn("PowerAndNetwork", "Windows did not say whether this connection is metered", ex);
            return null;
        }
        finally
        {
            if (manager is not null && Marshal.IsComObject(manager)) _ = Marshal.FinalReleaseComObject(manager);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte AcLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    [ComImport]
    [Guid("DCB00008-570F-4A9B-8D69-199FDBA5723B")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface INetworkCostManager
    {
        void GetCost(out uint cost, IntPtr destination);
    }
}
