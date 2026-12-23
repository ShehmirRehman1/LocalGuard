using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LocalGuard.Core.Reports;

/// <summary>Writes any part of the full report as readable tables. It knows no field names, so it cannot forget one.</summary>
internal static partial class HtmlDataTree
{
    [GeneratedRegex(@"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Za-z])(?=\d)", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex WordStart();

    [GeneratedRegex(@"^\d{4}-\d\d-\d\dT\d\d:\d\d", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex IsoTime();

    [GeneratedRegex(@"^(\d+\.)?\d\d:\d\d:\d\d(\.\d+)?\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 500)]
    private static partial Regex Duration();

    private static readonly HashSet<string> ShortNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "os", "cpu", "gpu", "gpus", "ram", "gb", "mb", "ms", "bios", "pc", "ai", "wsl", "id", "ids", "ip", "cve", "tpm", "asr", "url", "mhz", "mbps", "mcp"
    };

    public static void Write(StringBuilder html, string name, JsonNode? node)
    {
        var count = node is JsonArray list ? $" <span class=\"cnt\">{list.Count}</span>" : string.Empty;
        html.Append(CultureInfo.InvariantCulture, $"<details class=\"tech-details data\"><summary>{Encode(Title(name))}{count}</summary>");
        WriteValue(html, node);
        html.AppendLine("</details>");
    }

    private static void WriteValue(StringBuilder html, JsonNode? node)
    {
        switch (node)
        {
            case JsonObject obj:
                WriteObject(html, obj);
                break;
            case JsonArray { Count: 0 }:
                html.Append("<p class=\"muted\">The list is empty.</p>");
                break;
            case JsonArray array when array.All(item => item is JsonObject):
                WriteTable(html, [.. array.Select(item => item!.AsObject())]);
                break;
            case JsonArray array:
                html.Append("<ul>");
                foreach (var item in array) html.Append("<li>").Append(Text(item)).Append("</li>");
                html.Append("</ul>");
                break;
            default:
                html.Append("<p>").Append(Text(node)).Append("</p>");
                break;
        }
    }

    private static void WriteObject(StringBuilder html, JsonObject obj)
    {
        var simple = obj.Where(p => p.Value is null or JsonValue).ToList();
        if (simple.Count > 0)
        {
            html.Append("<table class=\"facts\"><tbody>");
            foreach (var (key, value) in simple) html.Append("<tr><th>").Append(Encode(Title(key))).Append("</th><td>").Append(Text(value)).Append("</td></tr>");
            html.Append("</tbody></table>");
        }

        foreach (var (key, value) in obj)
        {
            if (value is JsonObject or JsonArray) Write(html, key, value);
        }
    }

    private static void WriteTable(StringBuilder html, List<JsonObject> rows)
    {
        // A column that is empty in every row says so once below the table instead of taking up space
        var columns = rows.SelectMany(r => r.Select(p => p.Key)).Distinct(StringComparer.Ordinal).ToList();
        var used = columns.Where(c => rows.Exists(r => !IsEmpty(r[c]))).ToList();
        html.Append("<div class=\"wide\"><table><thead><tr>");
        foreach (var column in used) html.Append("<th>").Append(Encode(Title(column))).Append("</th>");
        html.Append("</tr></thead><tbody>");
        foreach (var row in rows)
        {
            html.Append("<tr>");
            foreach (var column in used)
            {
                html.Append("<td>");
                if (row[column] is JsonObject or JsonArray { Count: > 0 }) WriteValue(html, row[column]);
                else html.Append(row[column] is JsonArray ? "–" : Text(row[column]));
                html.Append("</td>");
            }

            html.Append("</tr>");
        }

        html.Append("</tbody></table></div>");
        var empty = columns.Except(used, StringComparer.Ordinal).Select(Title).ToList();
        if (empty.Count > 0) html.Append(CultureInfo.InvariantCulture, $"<p class=\"muted\">Empty or unknown in every row: {Encode(string.Join(", ", empty))}.</p>");
    }

    private static bool IsEmpty(JsonNode? node) => node switch
    {
        null => true,
        JsonArray array => array.Count == 0,
        JsonValue value => value.GetValueKind() == JsonValueKind.String && value.GetValue<string>().Length == 0,
        _ => false
    };

    private static string Text(JsonNode? node)
    {
        if (node is null) return "<span class=\"muted\">No value</span>";
        if (node is not JsonValue) return Encode(node.ToJsonString());
        return node.GetValueKind() switch
        {
            JsonValueKind.True => "Yes",
            JsonValueKind.False => "No",
            JsonValueKind.String when node.ToString() is var text => text.Length == 0
                ? "<span class=\"muted\">Empty</span>"
                : Duration().IsMatch(text) && TimeSpan.TryParse(text, CultureInfo.InvariantCulture, out var span)
                ? $"{(int)span.TotalHours} h {span.Minutes} min"
                : IsoTime().IsMatch(text) && DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)
                    ? time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
                    : Encode(text),
            _ => Encode(node.ToJsonString())
        };
    }

    internal static string Title(string name)
    {
        var words = WordStart().Replace(name, " ").Trim();
        if (words.EndsWith(" Utc", StringComparison.Ordinal)) words = words[..^4];
        if (words.Length == 0) return name;
        var parts = words.Split(' ').Select((word, i) => ShortNames.Contains(word) ? word.ToUpperInvariant() : i == 0 ? $"{char.ToUpperInvariant(word[0])}{word[1..].ToLowerInvariant()}" : word.ToLowerInvariant());
        return string.Join(' ', parts);
    }

    internal static string Encode(string? value) => WebUtility.HtmlEncode((value ?? string.Empty)
        .Replace("http://", "http[://]", StringComparison.OrdinalIgnoreCase)
        .Replace("https://", "https[://]", StringComparison.OrdinalIgnoreCase));
}
