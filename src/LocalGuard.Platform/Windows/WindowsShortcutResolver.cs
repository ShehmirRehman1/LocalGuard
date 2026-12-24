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

    /// <summary>Old texts in a shortcut use the letters of the region that Windows is set to. .NET alone would take them for UTF-8.</summary>
    private static readonly Encoding OfThisPc = CodePagesEncodingProvider.Instance.GetEncoding(0) ?? Encoding.Default;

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
                var info = data.Slice((int)offset, (int)linkInfoSize);
                var isExtended = linkInfoHeaderSize >= 36 && linkInfoSize >= 36; // then every text is there a second time, in Unicode
                targetPath = (isExtended ? Join(ReadText(info, 28, isWide: true), ReadText(info, 32, isWide: true)) : null) ?? Join(ReadText(info, 16, isWide: false), ReadText(info, 24, isWide: false));
            }

            offset += linkInfoSize;
        }

        string? arguments = null;
        var unicodeStrings = (linkFlags & isUnicode) != 0;
        var encoding = unicodeStrings ? Encoding.Unicode : OfThisPc;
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

    /// <summary>For a file in a shared folder, the first text ends with that folder and the second one goes on from there.</summary>
    private static string? Join(string? folder, string? rest) =>
        string.IsNullOrWhiteSpace(folder) ? null
        : string.IsNullOrWhiteSpace(rest) ? folder
        : $@"{folder.TrimEnd('\\')}\{rest.TrimStart('\\')}";

    private static string? ReadText(ReadOnlySpan<byte> info, int field, bool isWide)
    {
        var start = BinaryPrimitives.ReadUInt32LittleEndian(info.Slice(field, 4));
        if (start < 28 || start >= info.Length) return null;
        var text = info[(int)start..];
        if (isWide) return ReadNullTerminatedUtf16(text);
        var end = text.IndexOf((byte)0);
        return OfThisPc.GetString(end >= 0 ? text[..end] : text).Trim();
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
