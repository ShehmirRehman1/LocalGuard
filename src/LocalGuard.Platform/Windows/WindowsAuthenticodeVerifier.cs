using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using LocalGuard.Core.Logging;
using Microsoft.Win32.SafeHandles;

namespace LocalGuard.Platform.Windows;

/// <summary>
/// Verifies PE Authenticode digital signatures via embedded PKCS#7 (<c>crypt32.dll</c>
/// <c>CryptQueryObject</c>) with fallback to Windows system catalog lookup (<c>wintrust.dll</c>).
/// Replaces <c>X509CertificateLoader.LoadCertificateFromFile</c>, which only reads raw DER/PEM files.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsAuthenticodeVerifier
{
    private const string NoSignature = "Unsigned";
    private const uint CertQueryObjectFile = 1;
    private const uint CertQueryContentFlagPkcs7Signed = 1 << 8;
    private const uint CertQueryContentFlagPkcs7SignedEmbedded = 1 << 10;
    private const uint CertQueryFormatFlagBinary = 1 << 1;
    private const uint CmsgSignerInfoParam = 6;

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdRevocationCheckNone = 0x00000010;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00000004;

    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static (bool? IsSigned, string? Publisher) VerifyFile(string? filePath, ILocalGuardLogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return (null, null);
        }

        // Pass 1: Embedded Authenticode PKCS#7 signature verified via WinVerifyTrust
        if (VerifyEmbeddedTrust(filePath, logger))
        {
            var publisher = TryReadEmbeddedPublisher(filePath, logger);
            return (true, string.IsNullOrWhiteSpace(publisher) ? "Signed" : publisher);
        }

        // Pass 2: Windows Catalog (.cat) verification via WinVerifyTrust + real catalog signer extraction
        var catalog = TryVerifyCatalogSignature(filePath, logger);
        if (catalog.IsSigned == true)
        {
            return catalog;
        }

        return HasEmbeddedSignature(filePath) ? (false, "Untrusted or Invalid Signature") : catalog;
    }

    private static bool VerifyEmbeddedTrust(string filePath, ILocalGuardLogger? logger)
    {
        var pFilePath = IntPtr.Zero;
        var pFileInfo = IntPtr.Zero;
        var actionGuid = WinTrustActionGenericVerifyV2;
        var winTrustData = new WinTrustData
        {
            CbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
            DwUIChoice = WtdUiNone,
            FdwRevocationChecks = WtdRevokeNone,
            DwUnionChoice = WtdChoiceFile,
            DwStateAction = WtdStateActionVerify,
            DwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
        };

        try
        {
            pFilePath = Marshal.StringToHGlobalUni(filePath);
            var fileInfo = new WinTrustFileInfo
            {
                CbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                PcwszFilePath = pFilePath
            };
            pFileInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, pFileInfo, fDeleteOld: false);
            winTrustData.PUnionMember = pFileInfo;

            var status = WinVerifyTrust(IntPtr.Zero, ref actionGuid, ref winTrustData);
            return status == 0;
        }
        catch (Exception ex)
        {
            (logger ?? RunContext.Log).Warn("Authenticode", $"WinVerifyTrust embedded verification error for '{filePath}'", ex);
            return false;
        }
        finally
        {
            if (winTrustData.HWVTStateData != IntPtr.Zero)
            {
                winTrustData.DwStateAction = WtdStateActionClose;
                _ = WinVerifyTrust(IntPtr.Zero, ref actionGuid, ref winTrustData);
            }
            if (pFileInfo != IntPtr.Zero) Marshal.FreeHGlobal(pFileInfo);
            if (pFilePath != IntPtr.Zero) Marshal.FreeHGlobal(pFilePath);
        }
    }

    private static bool HasEmbeddedSignature(string filePath)
    {
        var hCertStore = IntPtr.Zero;
        var hMsg = IntPtr.Zero;
        try
        {
            return CryptQueryObject(
                CertQueryObjectFile,
                filePath,
                CertQueryContentFlagPkcs7SignedEmbedded,
                CertQueryFormatFlagBinary,
                0,
                out _,
                out _,
                out _,
                out hCertStore,
                out hMsg,
                IntPtr.Zero);
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Authenticode", $"Could not look for a signature in '{filePath}'", ex);
            return false;
        }
        finally
        {
            if (hMsg != IntPtr.Zero) _ = CryptMsgClose(hMsg);
            if (hCertStore != IntPtr.Zero) _ = CertCloseStore(hCertStore, 0);
        }
    }

    private static string? TryReadEmbeddedPublisher(string filePath, ILocalGuardLogger? logger)
    {
        var hCertStore = IntPtr.Zero;
        var hMsg = IntPtr.Zero;
        var signerInfoBuf = IntPtr.Zero;

        try
        {
            if (!CryptQueryObject(
                CertQueryObjectFile,
                filePath,
                CertQueryContentFlagPkcs7SignedEmbedded | CertQueryContentFlagPkcs7Signed,
                CertQueryFormatFlagBinary,
                0,
                out _,
                out _,
                out _,
                out hCertStore,
                out hMsg,
                IntPtr.Zero))
            {
                return null;
            }

            byte[]? expectedSerial = null;
            uint signerSize = 0;
            if (hMsg != IntPtr.Zero &&
                CryptMsgGetParam(hMsg, CmsgSignerInfoParam, 0, IntPtr.Zero, ref signerSize) &&
                signerSize > 0)
            {
                signerInfoBuf = Marshal.AllocHGlobal((int)signerSize);
                if (CryptMsgGetParam(hMsg, CmsgSignerInfoParam, 0, signerInfoBuf, ref signerSize))
                {
                    var signerHeader = Marshal.PtrToStructure<CmsgSignerInfoHeader>(signerInfoBuf);
                    if (signerHeader.SerialNumber.CbData > 0 &&
                        signerHeader.SerialNumber.CbData <= 64 &&
                        signerHeader.SerialNumber.PbData != IntPtr.Zero)
                    {
                        expectedSerial = new byte[signerHeader.SerialNumber.CbData];
                        Marshal.Copy(signerHeader.SerialNumber.PbData, expectedSerial, 0, expectedSerial.Length);
                    }
                }
            }

            if (hCertStore == IntPtr.Zero)
            {
                return "Signed (Unknown Publisher)";
            }

            string? fallbackPublisher = null;
            var pCert = IntPtr.Zero;
            while ((pCert = CertEnumCertificatesInStore(hCertStore, pCert)) != IntPtr.Zero)
            {
                try
                {
                    var ctx = Marshal.PtrToStructure<CertContext>(pCert);
                    if (ctx.PbCertEncoded == IntPtr.Zero || ctx.CbCertEncoded == 0 || ctx.CbCertEncoded > 65536)
                    {
                        continue;
                    }

                    var certBytes = new byte[ctx.CbCertEncoded];
                    Marshal.Copy(ctx.PbCertEncoded, certBytes, 0, certBytes.Length);
                    using var cert = X509CertificateLoader.LoadCertificate(certBytes);
                    var publisher = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);

                    if (expectedSerial is not null &&
                        cert.GetSerialNumber().SequenceEqual(expectedSerial))
                    {
                        _ = CertFreeCertificateContext(pCert);
                        pCert = IntPtr.Zero;
                        return string.IsNullOrWhiteSpace(publisher) ? cert.Subject : publisher;
                    }

                    fallbackPublisher ??= string.IsNullOrWhiteSpace(publisher) ? cert.Subject : publisher;
                }
                catch
                {
                    _ = CertFreeCertificateContext(pCert);
                    throw;
                }
            }

            return fallbackPublisher ?? "Signed";
        }
        catch (Exception ex)
        {
            (logger ?? RunContext.Log).Warn("Authenticode", $"Embedded publisher inspection error for '{filePath}'", ex);
            return null;
        }
        finally
        {
            if (signerInfoBuf != IntPtr.Zero) Marshal.FreeHGlobal(signerInfoBuf);
            if (hMsg != IntPtr.Zero) _ = CryptMsgClose(hMsg);
            if (hCertStore != IntPtr.Zero) _ = CertCloseStore(hCertStore, 0);
        }
    }

    /// <summary>Old catalogs list their files by the older kind of fingerprint. Both values are null when Windows could not look.</summary>
    private static (bool? IsSigned, string? Publisher) TryVerifyCatalogSignature(string filePath, ILocalGuardLogger? logger)
    {
        var newer = LookInCatalogs(filePath, "SHA256", logger);
        return newer is (false, NoSignature) ? LookInCatalogs(filePath, "SHA1", logger) : newer;
    }

    private static (bool? IsSigned, string? Publisher) LookInCatalogs(string filePath, string fingerprint, ILocalGuardLogger? logger)
    {
        var hCatAdmin = IntPtr.Zero;
        try
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, fingerprint, IntPtr.Zero, 0) ||
                hCatAdmin == IntPtr.Zero)
            {
                return (null, null);
            }

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            uint hashSize = 0;
            _ = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref hashSize, null, 0);
            if (hashSize == 0 || hashSize > 128)
            {
                return (null, null);
            }

            var hash = new byte[hashSize];
            if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fs.SafeFileHandle, ref hashSize, hash, 0))
            {
                return (null, null);
            }

            var prevCat = IntPtr.Zero;
            var hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref prevCat);
            if (hCatInfo == IntPtr.Zero)
            {
                return (false, NoSignature);
            }

            try
            {
                var catInfo = new CatalogInfo { CbStruct = (uint)Marshal.SizeOf<CatalogInfo>(), WszCatalogFile = string.Empty };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) ||
                    string.IsNullOrWhiteSpace(catInfo.WszCatalogFile))
                {
                    return (null, null);
                }

                if (!VerifyCatalogTrust(catInfo.WszCatalogFile, filePath, hash, hashSize, hCatAdmin, fs.SafeFileHandle, logger))
                {
                    return (false, "Untrusted or Invalid Catalog Signature");
                }

                var signer = TryReadEmbeddedPublisher(catInfo.WszCatalogFile, logger);
                return (true, string.IsNullOrWhiteSpace(signer) ? "Catalog Signed" : $"{signer} (Catalog Signed)");
            }
            finally
            {
                _ = CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            }
        }
        catch (Exception ex)
        {
            (logger ?? RunContext.Log).Warn("Authenticode", $"Catalog signature check error for '{filePath}'", ex);
            return (null, null);
        }
        finally
        {
            if (hCatAdmin != IntPtr.Zero) _ = CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static bool VerifyCatalogTrust(
        string catalogPath,
        string memberFilePath,
        byte[] hash,
        uint hashSize,
        IntPtr hCatAdmin,
        SafeFileHandle hMemberFile,
        ILocalGuardLogger? logger)
    {
        var pCatPath = IntPtr.Zero;
        var pMemberPath = IntPtr.Zero;
        var pMemberTag = IntPtr.Zero;
        var pHash = IntPtr.Zero;
        var pCatalogInfo = IntPtr.Zero;
        var refAdded = false;
        var actionGuid = WinTrustActionGenericVerifyV2;
        var winTrustData = new WinTrustData
        {
            CbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
            DwUIChoice = WtdUiNone,
            FdwRevocationChecks = WtdRevokeNone,
            DwUnionChoice = WtdChoiceCatalog,
            DwStateAction = WtdStateActionVerify,
            DwProvFlags = WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
        };

        try
        {
            pCatPath = Marshal.StringToHGlobalUni(catalogPath);
            pMemberPath = Marshal.StringToHGlobalUni(memberFilePath);
            pMemberTag = Marshal.StringToHGlobalUni(Convert.ToHexString(hash));
            pHash = Marshal.AllocHGlobal(hash.Length);
            Marshal.Copy(hash, 0, pHash, hash.Length);

            hMemberFile.DangerousAddRef(ref refAdded);
#pragma warning disable S3869 // SafeFileHandle is explicitly ref-counted across WinVerifyTrust P/Invoke and released in finally
            var catStruct = new WinTrustCatalogInfo
            {
                CbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                DwCatalogVersion = 0,
                PcwszCatalogFilePath = pCatPath,
                PcwszMemberTag = pMemberTag,
                PcwszMemberFilePath = pMemberPath,
                HMemberFile = hMemberFile.DangerousGetHandle(),
                PbCalculatedFileHash = pHash,
                CbCalculatedFileHash = hashSize,
                PcCatalogContext = IntPtr.Zero,
                HCatAdmin = hCatAdmin
            };
#pragma warning restore S3869
            pCatalogInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
            Marshal.StructureToPtr(catStruct, pCatalogInfo, fDeleteOld: false);
            winTrustData.PUnionMember = pCatalogInfo;

            var status = WinVerifyTrust(IntPtr.Zero, ref actionGuid, ref winTrustData);
            if (status != 0)
            {
                logger?.Info("Authenticode", $"WinVerifyTrust catalog returned 0x{status:X8} for '{memberFilePath}'");
            }
            return status == 0;
        }
        catch (Exception ex)
        {
            (logger ?? RunContext.Log).Warn("Authenticode", $"WinVerifyTrust catalog verification error for '{memberFilePath}'", ex);
            return false;
        }
        finally
        {
            if (refAdded) hMemberFile.DangerousRelease();
            if (winTrustData.HWVTStateData != IntPtr.Zero)
            {
                winTrustData.DwStateAction = WtdStateActionClose;
                _ = WinVerifyTrust(IntPtr.Zero, ref actionGuid, ref winTrustData);
            }
            if (pCatalogInfo != IntPtr.Zero) Marshal.FreeHGlobal(pCatalogInfo);
            if (pHash != IntPtr.Zero) Marshal.FreeHGlobal(pHash);
            if (pMemberTag != IntPtr.Zero) Marshal.FreeHGlobal(pMemberTag);
            if (pMemberPath != IntPtr.Zero) Marshal.FreeHGlobal(pMemberPath);
            if (pCatPath != IntPtr.Zero) Marshal.FreeHGlobal(pCatPath);
        }
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptQueryObject(
        uint dwObjectType,
        string pvObject,
        uint dwExpectedContentTypeFlags,
        uint dwExpectedFormatTypeFlags,
        uint dwFlags,
        out uint pdwMsgAndCertEncodingType,
        out uint pdwContentType,
        out uint pdwFormatType,
        out IntPtr phCertStore,
        out IntPtr phMsg,
        IntPtr ppvContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptMsgGetParam(
        IntPtr hCryptMsg,
        uint dwParamType,
        uint dwIndex,
        IntPtr pvData,
        ref uint pcbData);

    [DllImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CertEnumCertificatesInStore(IntPtr hCertStore, IntPtr pPrevCertContext);

    [DllImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertFreeCertificateContext(IntPtr pCertContext);

    [DllImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    [DllImport("crypt32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptMsgClose(IntPtr hCryptMsg);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        string? pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        SafeFileHandle hFile,
        ref uint pcbHash,
        [Out] byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        [In] byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin,
        IntPtr hCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        [In] ref Guid pgActionID,
        ref WinTrustData pWVTData);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CatalogInfo psCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseContext(
        IntPtr hCatAdmin,
        uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint CbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string WszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint CbStruct;
        public IntPtr PcwszFilePath;
        public IntPtr HFile;
        public IntPtr PgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint CbStruct;
        public uint DwCatalogVersion;
        public IntPtr PcwszCatalogFilePath;
        public IntPtr PcwszMemberTag;
        public IntPtr PcwszMemberFilePath;
        public IntPtr HMemberFile;
        public IntPtr PbCalculatedFileHash;
        public uint CbCalculatedFileHash;
        public IntPtr PcCatalogContext;
        public IntPtr HCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint CbStruct;
        public IntPtr PPolicyCallbackData;
        public IntPtr PSIPClientData;
        public uint DwUIChoice;
        public uint FdwRevocationChecks;
        public uint DwUnionChoice;
        public IntPtr PUnionMember;
        public uint DwStateAction;
        public IntPtr HWVTStateData;
        public IntPtr PwszURLReference;
        public uint DwProvFlags;
        public uint DwUIContext;
        public IntPtr PSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptoApiBlob
    {
        public uint CbData;
        public IntPtr PbData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CmsgSignerInfoHeader
    {
        public uint DwVersion;
        public CryptoApiBlob Issuer;
        public CryptoApiBlob SerialNumber;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertContext
    {
        public uint DwCertEncodingType;
        public IntPtr PbCertEncoded;
        public uint CbCertEncoded;
        public IntPtr PCertInfo;
        public IntPtr HCertStore;
    }
}
