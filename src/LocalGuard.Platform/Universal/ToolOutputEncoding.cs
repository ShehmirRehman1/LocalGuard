using System.Runtime.InteropServices;
using System.Text;

namespace LocalGuard.Platform.Universal;

/// <summary>
/// Modern tools print UTF-8, but the older ones of Windows print in the character set of its language. What is not valid UTF-8 is
/// read in that one, so that a name such as "Müller" stays whole.
/// </summary>
internal static class ToolOutputEncoding
{
    public static Encoding Create(int? otherCodePage = null) => Encoding.GetEncoding("utf-8", EncoderFallback.ReplacementFallback, new OtherCharacterSet(FindOther(otherCodePage)));

    private static Encoding? FindOther(int? codePage)
    {
        var page = codePage ?? (OperatingSystem.IsWindows() ? GetOEMCP() : Encoding.UTF8.CodePage);
        return page == Encoding.UTF8.CodePage ? null : CodePagesEncodingProvider.Instance.GetEncoding(page);
    }

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetOEMCP();

    private sealed class OtherCharacterSet(Encoding? other) : DecoderFallback
    {
        public override int MaxCharCount => 4;
        public override DecoderFallbackBuffer CreateFallbackBuffer() => new Buffer(other);
    }

    private sealed class Buffer(Encoding? other) : DecoderFallbackBuffer
    {
        private string _text = string.Empty;
        private int _next;

        public override int Remaining => _text.Length - _next;

        public override bool Fallback(byte[] bytesUnknown, int index)
        {
            _text = other?.GetString(bytesUnknown) ?? "\uFFFD";
            _next = 0;
            return true;
        }

        public override char GetNextChar() => _next < _text.Length ? _text[_next++] : '\0';

        public override bool MovePrevious()
        {
            if (_next == 0) return false;
            _next--;
            return true;
        }

        public override void Reset() => (_text, _next) = (string.Empty, 0);
    }
}
