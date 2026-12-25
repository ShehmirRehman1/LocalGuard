using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;

namespace LocalGuard.Core.Reports;

/// <summary>
/// The report for people: only what needs attention, with a picture of where to click. One file that loads nothing from the
/// internet. The scan is put in as data and never as markup, so a name on the PC cannot become part of the page.
/// </summary>
public static class WebReport
{
    private const string TemplateName = "LocalGuard.Core.Reports.Web.web-report.html";

    // The default encoder also escapes < > & and quotes, so nothing in the data can end the script element
    private static readonly JsonSerializerOptions DataOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>The small drawing of the app. The numbers say which step happens where.</summary>
    /// <param name="Tab">The page that the row with this name opens on <paramref name="Screen"/>.</param>
    /// <param name="Button">In the row when there is one, or else beside the title.</param>
    public sealed record Scene(string Screen, string? Tab, int? TabAt, string? Name, string? Detail, int? RowAt, string? Button, int? ButtonAt);

    public static string Build(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var template = ReadTemplate();
        var content = new
        {
            Id = data.Scan.TimestampUtc.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            Date = data.Scan.TimestampUtc.ToLocalTime().ToString("MMMM d, yyyy", CultureInfo.InvariantCulture),
            Menu = AppGuide.Screens.Select(s => s.Name).Where(n => n is not (ScreenNames.Activity or ScreenNames.Settings)), // these two are further down in the app
            Rules = HelpRules.Brief,
            Foot = Footer(data),
            Items = data.Todo.Items.Select(i => new
            {
                i.Id, Level = i.Urgency switch { TodoUrgency.FixNow => "now", TodoUrgency.FixSoon => "soon", _ => "unknown" },
                Icon = i.Icon.ToString(), i.Title, i.Reason, i.Why, i.Things, i.Steps, Note = i.Note.Length > 0 ? i.Note : null, Scene = Draw(i)
            })
        };
        return template
            .Replace("{{STYLE}}", HashOf(template, "<style>", "</style>"), StringComparison.Ordinal)
            .Replace("{{SCRIPT}}", HashOf(template, "<script>", "</script>"), StringComparison.Ordinal)
            .Replace("{{DATA}}", JsonSerializer.Serialize(content, DataOptions), StringComparison.Ordinal);
    }

    /// <summary>Null when the steps are outside LocalGuard, because a picture could only be a guess there.</summary>
    public static Scene? Draw(TodoItem item)
    {
        if (item.Place?.AppScreen is not { } screen) return null;
        var step = 1;
        int? tabAt = item.Place.Tab is null ? null : ++step;
        int? rowAt = item.RowName is null || item.Place.Entry is { IsBehindTheRow: false } ? null : ++step;
        int? buttonAt = item.Place.Entry is null ? null : step + 1;
        return new Scene(screen.Name, item.Place.Tab, tabAt, item.RowName, item.RowDetail, rowAt, item.Place.Entry?.Button, buttonAt);
    }

    // What is not on the page is said here, so that a short page does not look like a complete one
    private static List<string> Footer(ReportData data)
    {
        var coverage = data.Scan.Coverage;
        var hints = data.Todo.SmallHints.Count;
        var lines = new List<string> { coverage.Headline };
        if (hints > 0) lines.Add(hints == 1 ? $"1 small hint is not shown here. It is in LocalGuard on {ScreenNames.Home}." : $"{hints} small hints are not shown here. They are in LocalGuard on {ScreenNames.Home}.");
        lines.Add(ScanCheckCatalog.NeverChecked[0]);
        lines.Add($"This page shows only what needs you. {AppGuide.LinkTo("SaveEverythingForAi")} saves everything.");
        lines.Add(data.Privacy.HidesPersonalDetails ? "Personal details are hidden." : data.Privacy.Describe());
        return lines;
    }

    private static string ReadTemplate()
    {
        using var stream = typeof(WebReport).Assembly.GetManifestResourceStream(TemplateName) ?? throw new InvalidOperationException("The page of the web report is missing in LocalGuard.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    // The browser runs only a script and a style with exactly this fingerprint
    private static string HashOf(string page, string open, string close)
    {
        var start = page.IndexOf(open, StringComparison.Ordinal) + open.Length;
        var text = page[start..page.IndexOf(close, start, StringComparison.Ordinal)];
        return $"sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(text)))}";
    }
}
