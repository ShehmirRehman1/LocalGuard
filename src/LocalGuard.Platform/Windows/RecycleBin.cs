using System.Runtime.InteropServices;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;

namespace LocalGuard.Platform.Windows;

public interface IRecycleBin
{
    /// <summary>Null when Windows does not tell.</summary>
    RecycleBinContents? Read();

    void Empty();
}

/// <summary>The bins of this Windows account on all drives, through Windows itself. Bins of other accounts are not read or emptied.</summary>
public sealed class WindowsRecycleBin : IRecycleBin
{
    private const uint WithoutQuestionWindowOrSound = 0x1 | 0x2 | 0x4; // LocalGuard has asked already

    public RecycleBinContents? Read()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var info = new BinInfo { StructSize = Marshal.SizeOf<BinInfo>() };
        return SHQueryRecycleBin(null, ref info) == 0 ? new RecycleBinContents(Math.Round(info.Bytes / 1048576d, 2), info.Items) : null;
    }

    public void Empty()
    {
        if (OperatingSystem.IsWindows()) Marshal.ThrowExceptionForHR(SHEmptyRecycleBin(IntPtr.Zero, null, WithoutQuestionWindowOrSound));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BinInfo
    {
        public int StructSize;
        public long Bytes;
        public long Items;
    }

    [DllImport("shell32.dll", EntryPoint = "SHQueryRecycleBinW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHQueryRecycleBin(string? drive, ref BinInfo info);

    [DllImport("shell32.dll", EntryPoint = "SHEmptyRecycleBinW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHEmptyRecycleBin(IntPtr window, string? drive, uint flags);
}

/// <summary>Empties the bin only while it holds what the user agreed to delete, looks again afterwards, and records what it saw.</summary>
public sealed class RecycleBinCleaner(LocalGuardDb db, IRecycleBin bin, ILocalGuardLogger logger)
{
    public RecycleBinContents? Read() => bin.Read();

    public (bool IsComplete, string Summary) Empty(RecycleBinContents agreed)
    {
        ArgumentNullException.ThrowIfNull(agreed);
        if (bin.Read() != agreed) return (false, "The Recycle Bin changed after you were asked, so nothing was deleted. Look at it, then try again.");

        try
        {
            bin.Empty();
        }
        catch (Exception ex)
        {
            logger.Warn("RecycleBin", "Windows could not empty the Recycle Bin", ex); // what is still there is read next
        }

        if (bin.Read() is not { } left) return Record("Unknown", "Windows was asked to empty the Recycle Bin, but LocalGuard could not check the result.");

        var freed = new RecycleBinContents(Math.Round(Math.Max(0, agreed.SizeMb - left.SizeMb), 2), Math.Max(0, agreed.Items - left.Items));
        var summary = left.Items == 0
            ? $"Recycle Bin emptied: {freed.CountText} deleted, {freed.SizeMb:F1} MB freed."
            : $"The Recycle Bin is not empty: {left.CountText} {(left.Items == 1 ? "is" : "are")} still there. {freed.SizeMb:F1} MB freed.";
        if (freed.Items > 0)
        {
            db.AppendCleanupHistory(new CleanupHistoryRecord { Category = "Recycle Bin", ReclaimedMb = freed.SizeMb, ItemsRemoved = (int)Math.Min(int.MaxValue, freed.Items), Details = summary });
        }

        return Record(left.Items == 0 ? "Verified" : freed.Items > 0 ? "Partial" : "Failed", summary);
    }

    private (bool IsComplete, string Summary) Record(string status, string summary)
    {
        logger.Info("RecycleBin", summary);
        db.AppendAudit(new AuditRecord
        {
            Source = "RecycleBin",
            Action = "EmptyRecycleBin",
            Target = "Recycle Bin",
            Reason = "User requested to empty the Recycle Bin",
            PrivilegeLevel = "StandardUser",
            Result = summary,
            VerificationStatus = status,
            Details = summary
        });
        return (status == "Verified", summary);
    }
}
