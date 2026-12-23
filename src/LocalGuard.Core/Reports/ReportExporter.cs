using System.IO.Compression;
using System.Text;
using System.Text.Json.Nodes;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

public static class ReportExporter
{
    public const int MaxBundleLogLines = 100_000;

    /// <summary>The full report for programs: everything the scan found, in one file.</summary>
    public static string ExportJson(ReportData data) => FullReport.Build(data).ToJsonString(ReportData.JsonOptions);

    /// <summary>The full report for people: a guide on top, and everything the scan found below it.</summary>
    public static string ExportHtml(ReportData data) => HtmlReportBuilder.BuildHtml(data);

    public static string ExportPlainText(ReportData data) => ShortReport.ToPlainText(data);
    public static string ExportMarkdownSummary(ReportData data) => ShortReport.ToMarkdown(data);
    public static byte[] ExportPdfBytes(ReportData data) => PdfWriter.Write(ShortReport.ToPlainText(data));
    public static string ExportAiBriefJson(ReportData data) => DeviceReportBuilder.SerializeAiBriefJson(DeviceReportBuilder.BuildAiBrief(data));
    public static string ExportAiBriefPrompt(ReportData data) => DeviceReportBuilder.BuildAiBriefClipboardPrompt(DeviceReportBuilder.BuildAiBrief(data));

    public static string ExportManifest(DeviceScanSnapshot snapshot) =>
        WorkstationManifestService.SerializeManifest(WorkstationManifestService.CreateFromSnapshot(snapshot));

    public static string ExportCsvInventory(ReportData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var sb = new StringBuilder();
        sb.AppendLine("Name,PackageId,Version,Source,Publisher,CanonicalId,InstallLocation");
        foreach (var app in data.Scan.SoftwareInventory.Applications)
        {
            sb.AppendLine(string.Join(',', new[] { app.Name, app.PackageId, app.Version, app.Source, app.Publisher, app.CanonicalId, app.InstallLocation }.Select(CsvField)));
        }

        return sb.ToString();
    }

    public static void ExportSupportBundleZip(string zipPath, ReportData data, IReadOnlyList<string> logLines, string machineName, string userName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(zipPath);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(logLines);

        var dir = Path.GetDirectoryName(zipPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);

        var tmpZip = $"{zipPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var archive = ZipFile.Open(tmpZip, ZipArchiveMode.Create))
            {
                WriteZipEntry(archive, "report.html", ExportHtml(data));
                WriteZipEntry(archive, "report.json", ExportJson(data));
                WriteZipEntry(archive, "short-report.txt", ExportPlainText(data));
                WriteZipEntry(archive, "short-report.md", ExportMarkdownSummary(data));
                WriteZipEntry(archive, "ai-brief-prompt.txt", ExportAiBriefPrompt(data));
                WriteZipEntry(archive, "apps.csv", ExportCsvInventory(data));
                WriteZipEntry(archive, "log.jsonl", DescribeLogCut(logLines.Count) + string.Join(Environment.NewLine, logLines.Select(l => CleanLogLine(l, machineName, userName, data.Privacy.HidesPersonalDetails))));
            }

            File.Move(tmpZip, zipPath, overwrite: true);
        }
        finally
        {
            File.Delete(tmpZip); // gone already when the move worked
        }
    }

    private static string DescribeLogCut(int lines) => lines < MaxBundleLogLines
        ? string.Empty
        : $"{{\"event\":\"log.cut\",\"message\":\"Only the newest {MaxBundleLogLines} lines are here. The log folder on the PC has the older ones.\"}}{Environment.NewLine}";

    // Decoded first, so that an escaped folder name is recognised
    private static string CleanLogLine(string line, string machineName, string userName, bool hidePersonalDetails)
    {
        try
        {
            return PrivacyScrubber.ScrubJson(JsonNode.Parse(line), machineName, hidePersonalDetails, userName)?.ToJsonString() ?? string.Empty;
        }
        catch (System.Text.Json.JsonException)
        {
            // Quiet: a line that a crash cut off is still worth keeping as text
            return PrivacyScrubber.Scrub(line, machineName, hidePersonalDetails, userName);
        }
    }

    private static void WriteZipEntry(ZipArchive archive, string entryName, string content)
    {
        var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(content);
    }

    private static string CsvField(string? value)
    {
        var text = SecretRedactor.Redact(value);
        // Neutralize spreadsheet formula triggers (CWE-1236) including leading-whitespace bypasses
        var trimmedStart = text.TrimStart();
        if (trimmedStart.Length > 0 && trimmedStart[0] is '=' or '+' or '-' or '@' ||
            text.Length > 0 && text[0] is '\t' or '\r')
        {
            text = "'" + text;
        }

        if (text.Contains('"') || text.Contains(',') || text.Contains('\n') || text.Contains('\r'))
        {
            return $"\"{text.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
        }
        return text;
    }
}
