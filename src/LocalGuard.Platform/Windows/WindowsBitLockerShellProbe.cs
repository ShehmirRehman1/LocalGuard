using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Reads the standard-user Windows Shell property <c>System.Volume.BitLockerProtection</c>
/// on a dedicated STA thread so Shell COM property stores work even when invoked from MTA
/// thread-pool workers, revealing BitLocker state without requiring UAC elevation.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsBitLockerShellProbe
{
    private static readonly Guid IidPropertyStore = new("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
    private static readonly PropertyKey FallbackKeyBitLockerProtection = new()
    {
        FmtId = new Guid("65A98875-3C80-40AB-ABBC-EFDAF77DBEE2"),
        Pid = 2
    };

    public static (int? StatusCode, string Description) TryGetSystemDriveStatus(ILocalGuardLogger logger)
    {
        (int? StatusCode, string Description) result = (null, "BitLocker probe did not run.");
        Exception? capturedEx = null;

        var staThread = new Thread(() =>
        {
            try
            {
                result = QueryOnCurrentThread(logger);
            }
            catch (Exception ex)
            {
                capturedEx = ex; // Quiet: thrown again below, on the thread that asked
            }
        });

        staThread.SetApartmentState(ApartmentState.STA);
        staThread.IsBackground = true;
        staThread.Start();

        if (!staThread.Join(TimeSpan.FromSeconds(5)))
        {
            logger.Warn("WindowsSecurity", "Unelevated BitLocker STA probe timed out after 5s.");
            return (null, "BitLocker shell property query timed out.");
        }

        if (capturedEx is not null)
        {
            logger.Warn("WindowsSecurity", "Unelevated BitLocker STA probe threw exception", capturedEx);
            return (null, capturedEx.Message);
        }

        return result;
    }

    private static (int? StatusCode, string Description) QueryOnCurrentThread(ILocalGuardLogger logger)
    {
        IPropertyStore? store = null;
        var pv = default(PropVariant);
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            if (PSGetPropertyKeyFromName("System.Volume.BitLockerProtection", out var key) != 0)
            {
                key = FallbackKeyBitLockerProtection;
            }

            var iid = IidPropertyStore;
            var hr = SHGetPropertyStoreFromParsingName(root, IntPtr.Zero, 0, ref iid, out store);
            if (hr != 0 || store is null)
            {
                logger.Warn("WindowsSecurity", $"SHGetPropertyStoreFromParsingName('{root}') returned HRESULT 0x{hr:X8}");
                return (null, $"Shell property store unavailable (HRESULT 0x{hr:X8}).");
            }

            hr = store.GetValue(ref key, out pv);
            if (hr != 0)
            {
                logger.Warn("WindowsSecurity", $"IPropertyStore.GetValue(BitLockerProtection) returned HRESULT 0x{hr:X8}");
                return (null, $"BitLocker shell property read failed (HRESULT 0x{hr:X8}).");
            }

            // VT_I4 (3) or VT_UI4 (19)
            if (pv.Vt is 3 or 19)
            {
                var status = unchecked((int)(pv.Data1.ToInt64() & 0xFFFFFFFF));
                return (status, DescribeStatus(status));
            }

            logger.Warn("WindowsSecurity", $"BitLocker shell property returned unexpected VARTYPE {pv.Vt}");
            return (null, $"BitLocker shell property returned VT={pv.Vt}.");
        }
        finally
        {
            try { _ = PropVariantClear(ref pv); }
            catch (Exception pvEx) { logger.Warn("WindowsSecurity", "PropVariantClear failed", pvEx); }

            if (store is not null)
            {
                try { _ = Marshal.ReleaseComObject(store); }
                catch (Exception comEx) { logger.Warn("WindowsSecurity", "ReleaseComObject failed", comEx); }
            }
        }
    }

    public static string DescribeStatus(int code) => code switch
    {
        1 => "BitLocker On (Drive Protected)",
        2 => "BitLocker Off",
        3 => "BitLocker Encryption In Progress",
        4 => "BitLocker Decryption In Progress",
        5 => "BitLocker Protection Suspended",
        6 => "BitLocker Locked",
        7 => "BitLocker Waiting Activation / Unknown",
        8 => "BitLocker Encrypted (Pre-activation)",
        _ => $"BitLocker Shell Status Code {code}"
    };

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHGetPropertyStoreFromParsingName(
        string pszPath,
        IntPtr pbc,
        int flags,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IPropertyStore? ppv);

    [DllImport("propsys.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PSGetPropertyKeyFromName(
        string pszName,
        out PropertyKey ppropkey);

    [DllImport("ole32.dll", PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int PropVariantClear(ref PropVariant pvar);

    [ComImport]
    [Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore
    {
        [PreserveSig]
        int GetCount(out uint cProps);

        [PreserveSig]
        int GetAt(uint iProp, out PropertyKey pkey);

        [PreserveSig]
        int GetValue(ref PropertyKey key, out PropVariant pv);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PropertyKey
    {
        public Guid FmtId;
        public uint Pid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PropVariant
    {
        public ushort Vt;
        public ushort Reserved1;
        public ushort Reserved2;
        public ushort Reserved3;
        public IntPtr Data1;
        public IntPtr Data2;
    }
}
