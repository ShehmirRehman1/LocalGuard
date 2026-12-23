using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Text;
using LocalGuard.Core.Logging;

namespace LocalGuard.Platform.Windows;

public sealed record ShortcutDetails(string? TargetPath, string? Arguments);

/// <summary>
/// Pure-managed MS-SHLLINK (.lnk) parser that extracts the local target executable path
/// and command-line arguments without invoking WScript.Shell or launching any target process.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsShortcutResolver
{
    private const long MaxShortcutBytes = 1024 * 1024;

    public static string? ResolveTargetPath(string lnkPath) =>
        ResolveDetails(lnkPath)?.TargetPath;

    public static ShortcutDetails? ResolveDetails(string lnkPath)
    {
        if (string.IsNullOrWhiteSpace(lnkPath) || !File.Exists(lnkPath)) return null;
        try
        {
            var info = new FileInfo(lnkPath);
            if (info.Length <= 0 || info.Length > MaxShortcutBytes) return null;
            var bytes = File.ReadAllBytes(lnkPath);
            return ParseShortcutDetails(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            RunContext.Log.Warn("Shortcuts", $"Could not read the shortcut {Path.GetFileName(lnkPath)}", ex);
            return null;
        }
    }

    public static string? ParseTargetPath(ReadOnlySpan<byte> data) =>
        ParseShortcutDetails(data)?.TargetPath;

    public static ShortcutDetails? ParseShortcutDetails(ReadOnlySpan<byte> data)
    {
        // ShellLinkHeader is 76 bytes (0x4C)
        if (data.Length < 76 || BinaryPrimitives.ReadUInt32LittleEndian(data) != 0x0000004Cu)
        {
            return null;
        }

        var linkFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0x14, 4));
        const uint hasLinkTargetIdList = 1u << 0;
        const uint hasLinkInfo = 1u << 1;
        const uint hasName = 1u << 2;
        const uint hasRelativePath = 1u << 3;
        const uint hasWorkingDir = 1u << 4;
        const uint hasArguments = 1u << 5;
        const uint isUnicode = 1u << 7;

        long offset = 76;
        if ((linkFlags & hasLinkTargetIdList) != 0)
        {
            if (offset + 2 > data.Length) return null;
            var idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice((int)offset, 2));
            if (offset + 2L + idListSize > data.Length) return null;
            offset += 2L + idListSize;
        }

        string? targetPath = null;
        if ((linkFlags & hasLinkInfo) != 0)
        {
            if (offset + 28L > data.Length)
            {
                return null;
            }

            var linkInfoSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset, 4));
            var linkInfoHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset + 4, 4));
            var linkInfoFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset + 8, 4));
            const uint volumeIdAndLocalBasePath = 1u;

            if (linkInfoSize < 28 || offset + linkInfoSize > data.Length)
            {
                return null;
            }

            if ((linkInfoFlags & volumeIdAndLocalBasePath) != 0 && linkInfoHeaderSize >= 28)
            {
                // Prefer Unicode LocalBasePathOffsetUnicode when extended LinkInfo header (>= 36) is present
                if (linkInfoHeaderSize >= 36 && offset + 32L <= data.Length)
                {
                    var unicodeRelOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset + 28, 4));
                    if (unicodeRelOffset >= linkInfoHeaderSize && unicodeRelOffset < linkInfoSize)
                    {
                        var str = ReadNullTerminatedUtf16(data.Slice((int)(offset + unicodeRelOffset), (int)(linkInfoSize - unicodeRelOffset)));
                        if (!string.IsNullOrWhiteSpace(str)) targetPath = str;
                    }
                }

                if (targetPath is null)
                {
                    var localBaseRelOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset + 16, 4));
                    if (localBaseRelOffset >= 28 && localBaseRelOffset < linkInfoSize)
                    {
                        var ascii = ReadNullTerminatedAscii(data.Slice((int)(offset + localBaseRelOffset), (int)(linkInfoSize - localBaseRelOffset)));
                        if (!string.IsNullOrWhiteSpace(ascii)) targetPath = ascii;
                    }
                }
            }

            offset += linkInfoSize;
        }

        string? arguments = null;
        var unicodeStrings = (linkFlags & isUnicode) != 0;
        var encoding = unicodeStrings ? Encoding.Unicode : Encoding.Default;
        var bytesPerChar = unicodeStrings ? 2L : 1L;
        uint[] stringDataFlags = [hasName, hasRelativePath, hasWorkingDir, hasArguments];

        foreach (var flag in stringDataFlags)
        {
            if ((linkFlags & flag) == 0) continue;
            if (offset + 2L > data.Length) break;

            var charCount = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice((int)offset, 2));
            offset += 2L;
            var byteCount = charCount * bytesPerChar;
            if (offset + byteCount > data.Length) break;

            if (flag == hasArguments && byteCount > 0)
            {
                var argText = encoding.GetString(data.Slice((int)offset, (int)byteCount)).TrimEnd('\0').Trim();
                if (!string.IsNullOrWhiteSpace(argText))
                {
                    arguments = argText;
                }
            }

            offset += byteCount;
        }

        return targetPath is null && arguments is null
            ? null
            : new ShortcutDetails(targetPath, arguments);
    }

    private static string ReadNullTerminatedAscii(ReadOnlySpan<byte> slice)
    {
        var nul = slice.IndexOf((byte)0);
        var trimmed = nul >= 0 ? slice[..nul] : slice;
        return Encoding.Default.GetString(trimmed).Trim();
    }

    private static string ReadNullTerminatedUtf16(ReadOnlySpan<byte> slice)
    {
        var byteLen = slice.Length - (slice.Length % 2);
        for (var i = 0; i < byteLen; i += 2)
        {
            if (slice[i] == 0 && slice[i + 1] == 0)
            {
                return Encoding.Unicode.GetString(slice[..i]).Trim();
            }
        }
        return Encoding.Unicode.GetString(slice[..byteLen]).Trim();
    }
}
