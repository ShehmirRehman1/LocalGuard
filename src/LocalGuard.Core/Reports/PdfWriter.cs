using System.Text;

namespace LocalGuard.Core.Reports;

/// <summary>Writes plain text as a valid multi-page PDF 1.4 file, without another library.</summary>
internal static class PdfWriter
{
    public static byte[] Write(string text)
    {
        var wrappedLines = WrapTextLines(ToPdfText(text), 92);

        const int linesPerPage = 52;
        var pages = new List<List<string>>();
        for (var i = 0; i < wrappedLines.Count; i += linesPerPage)
        {
            pages.Add(wrappedLines.Skip(i).Take(linesPerPage).ToList());
        }

        // Object numbering:
        // 1 = Catalog, 2 = Pages, 3 = Font Helvetica, then pairs of (Page, ContentStream) starting at 4
        var objects = new Dictionary<int, string>();
        var pageRefs = new List<string>();
        var nextObjId = 4;

        foreach (var pageLines in pages)
        {
            var pageObjId = nextObjId++;
            var contentObjId = nextObjId++;
            pageRefs.Add($"{pageObjId} 0 R");

            var streamSb = new StringBuilder();
            streamSb.AppendLine("BT");
            streamSb.AppendLine("/F1 9 Tf");
            streamSb.AppendLine("48 752 Td");
            streamSb.AppendLine("13 TL");

            foreach (var line in pageLines)
            {
                streamSb.Append('(').Append(EscapePdfString(ToFontLetters(line))).AppendLine(") Tj");
                streamSb.AppendLine("T*");
            }
            streamSb.Append("ET");

            var streamText = streamSb.ToString();
            var streamLen = Encoding.Latin1.GetByteCount(streamText);
            objects[contentObjId] = $"<< /Length {streamLen} >>\nstream\n{streamText}\nendstream";
            objects[pageObjId] = $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {contentObjId} 0 R >>";
        }

        objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
        objects[2] = $"<< /Type /Pages /Kids [{string.Join(" ", pageRefs)}] /Count {pageRefs.Count} >>";
        objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";

        using var ms = new MemoryStream();
        void Write(string s)
        {
            var bytes = Encoding.Latin1.GetBytes(s);
            ms.Write(bytes, 0, bytes.Length);
        }

        Write("%PDF-1.4\n");
        // Write 4 high-bit (>0x80) binary marker bytes verbatim per PDF 1.4 §3.4.1 
        ms.Write([0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A]);
        var totalObjects = objects.Count;
        var offsets = new long[totalObjects + 1];

        for (var id = 1; id <= totalObjects; id++)
        {
            offsets[id] = ms.Position;
            Write($"{id} 0 obj\n{objects[id]}\nendobj\n");
        }

        var xrefOffset = ms.Position;
        Write($"xref\n0 {totalObjects + 1}\n");
        Write("0000000000 65535 f \n");
        for (var id = 1; id <= totalObjects; id++)
        {
            Write($"{offsets[id]:D10} 00000 n \n");
        }

        Write("trailer\n");
        Write($"<< /Size {totalObjects + 1} /Root 1 0 R >>\n");
        Write($"startxref\n{xrefOffset}\n%%EOF\n");
        return ms.ToArray();
    }

    private static string ToPdfText(string text)
    {
        var plain = string.Join('\n', text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').Select(ToFontLetters));
        return plain.Count(c => c == '?') > text.Count(c => c == '?')
            ? $"{plain}\nSome letters cannot be shown in this PDF and appear as a question mark. The other report formats show them."
            : plain;
    }

    private static List<string> WrapTextLines(string text, int maxWidth)
    {
        var result = new List<string>();
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            if (raw.Length <= maxWidth)
            {
                result.Add(raw);
                continue;
            }
            var idx = 0;
            while (idx < raw.Length)
            {
                var len = Math.Min(maxWidth, raw.Length - idx);
                // Between two words, or in the middle of one that is longer than a line
                if (idx + len < raw.Length && raw.LastIndexOf(' ', idx + len, len) is var space && space > idx) len = space - idx + 1;
                result.Add(raw.Substring(idx, len).TrimEnd());
                idx += len;
            }
        }
        return result;
    }

    private static readonly Dictionary<char, string> Typography = new()
    {
        ['→'] = "->", ['–'] = "-", ['—'] = "-", ['…'] = "...", ['’'] = "'", ['‘'] = "'", ['“'] = "\"", ['”'] = "\"", ['\u00a0'] = " "
    };

    /// <summary>The built-in PDF font has the letters of western Europe. A question mark shows that one is missing.</summary>
    private static string ToFontLetters(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (Typography.TryGetValue(ch, out var plain)) sb.Append(plain);
            else sb.Append(ch is (>= ' ' and <= '~') or (>= '¡' and <= 'ÿ') ? ch : '?');
        }

        return sb.ToString();
    }

    private static string EscapePdfString(string value) =>
        value.Replace(@"\", @"\\", StringComparison.Ordinal)
             .Replace("(", @"\(", StringComparison.Ordinal)
             .Replace(")", @"\)", StringComparison.Ordinal);
}
