using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Reads the standard health page of an NVMe drive. The drive is opened without read or write access, so this needs
/// no administrator rights and cannot touch any data. Windows allows no such query for SATA and USB drives.
/// </summary>
public static class NvmeHealthReader
{
    private const uint QueryProperty = 0x2D1400; // IOCTL_STORAGE_QUERY_PROPERTY
    private const int DeviceProtocolSpecificProperty = 50;
    private const int ProtocolTypeNvme = 3;
    private const int DataTypeLogPage = 2;
    private const int HealthLogPage = 2;
    private const int HeaderSize = 8;
    private const int ProtocolDataSize = 40;
    private const int PageSize = 512;
    private const int KelvinOffset = 273;

    [SupportedOSPlatform("windows")]
    public static bool TryRead(int driveNumber, DiskHealthInfo disk, ILocalGuardLogger logger)
    {
        ArgumentNullException.ThrowIfNull(disk);
        ArgumentNullException.ThrowIfNull(logger);
        using var handle = CreateFile($@"\\.\PhysicalDrive{driveNumber}", 0, FileShare.ReadWrite, IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            logger.Info("NvmeHealth", $"Drive {driveNumber} could not be opened (error {Marshal.GetLastPInvokeError()}).");
            return false;
        }

        var buffer = new byte[HeaderSize + ProtocolDataSize + PageSize];
        int[] query = [DeviceProtocolSpecificProperty, 0, ProtocolTypeNvme, DataTypeLogPage, HealthLogPage, 0, ProtocolDataSize, PageSize];
        for (var i = 0; i < query.Length; i++) BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(i * sizeof(int)), query[i]);

        if (!DeviceIoControl(handle, QueryProperty, buffer, buffer.Length, buffer, buffer.Length, out var returned, IntPtr.Zero))
        {
            logger.Info("NvmeHealth", $"Drive {driveNumber} gave no health page (error {Marshal.GetLastPInvokeError()}).");
            return false;
        }
        return TryApply(buffer.AsSpan(0, Math.Clamp(returned, 0, buffer.Length)), disk, DateTimeOffset.UtcNow);
    }

    /// <summary>Decodes Windows' reply. Returns false, changing nothing, when the reply is cut off or empty.</summary>
    internal static bool TryApply(ReadOnlySpan<byte> reply, DiskHealthInfo disk, DateTimeOffset now)
    {
        if (reply.Length < HeaderSize + ProtocolDataSize) return false;
        var offset = BinaryPrimitives.ReadInt32LittleEndian(reply[24..]);
        var length = BinaryPrimitives.ReadInt32LittleEndian(reply[28..]);
        if (offset < ProtocolDataSize || length < PageSize || offset > reply.Length - HeaderSize - PageSize) return false;

        var page = reply.Slice(HeaderSize + offset, PageSize);
        var kelvin = BinaryPrimitives.ReadUInt16LittleEndian(page[1..]);
        if (page.IndexOfAnyExcept((byte)0) < 0) return false;

        disk.TemperatureCelsius = kelvin > KelvinOffset ? kelvin - KelvinOffset : null;
        disk.SparePercent = page[3];
        disk.WearPercent = page[5];
        disk.PowerOnHours = ReadCounter(page[128..]);
        disk.ReadErrorsUncorrected = ReadCounter(page[160..]);
        disk.HasDriveWarning = page[0] != 0;
        disk.HealthReadUtc = now;
        if (disk.HasDriveWarning)
        {
            disk.Status = HealthStatus.Critical;
            disk.HealthStatusText = "Drive warning";
        }
        return true;
    }

    // The counters are 128 bits wide, far beyond any real drive; the lower half is enough
    private static long ReadCounter(ReadOnlySpan<byte> field) => (long)Math.Min(BinaryPrimitives.ReadUInt64LittleEndian(field), long.MaxValue);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFile(string fileName, uint access, FileShare share, IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] input, int inputSize, byte[] output, int outputSize, out int returned, IntPtr overlapped);
}
