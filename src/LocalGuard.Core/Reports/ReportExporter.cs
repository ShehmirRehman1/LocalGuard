using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;

namespace LocalGuard.Core.Reports;

public static class ReportExporter
{
    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string ExportJson(DeviceScanSnapshot snapshot, bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return ScrubbedJson(snapshot, snapshot.MachineName, anonymizePersonalInfo);
    }

    private static string ScrubbedJson<T>(T value, string machineName, bool anonymizePersonalInfo)
    {
        var scrubbed = PrivacyScrubber.ScrubJson(JsonSerializer.SerializeToNode(value, PrettyJsonOptions), machineName, anonymizePersonalInfo);
        return SecretRedactor.Redact(scrubbed?.ToJsonString(PrettyJsonOptions) ?? "null");
    }

    public static string ExportAiBriefJson(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true) =>
        DeviceReportBuilder.SerializeAiBriefJson(
            DeviceReportBuilder.BuildAiBrief(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));

    public static string ExportAiBriefPrompt(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true) =>
        DeviceReportBuilder.BuildAiBriefClipboardPrompt(
            DeviceReportBuilder.BuildAiBrief(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));

    public static string ExportFullDiagnosticJson(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true) =>
        DeviceReportBuilder.SerializeFullDiagnosticJson(snapshot, auditEvents, diff, trends, anonymizePersonalInfo);

    public static string ExportManifest(DeviceScanSnapshot snapshot) =>
        WorkstationManifestService.SerializeManifest(WorkstationManifestService.CreateFromSnapshot(snapshot));

    public static string ExportCsvInventory(DeviceScanSnapshot snapshot, bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        string Field(string? value) => CsvField(PrivacyScrubber.Scrub(value, snapshot.MachineName, anonymizePersonalInfo));
        var sb = new StringBuilder();
        sb.AppendLine("Name,PackageId,Version,Source,Publisher,CanonicalId,InstallLocation");
        foreach (var app in snapshot.SoftwareInventory.Applications)
        {
            sb.Append(Field(app.Name)).Append(',')
              .Append(Field(app.PackageId)).Append(',')
              .Append(Field(app.Version)).Append(',')
              .Append(Field(app.Source)).Append(',')
              .Append(Field(app.Publisher)).Append(',')
              .Append(Field(app.CanonicalId)).Append(',')
              .AppendLine(Field(app.InstallLocation));
        }
        return sb.ToString();
    }

    public static string ExportMarkdownSummary(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# LocalGuard Device Report — {EscapeMarkdown(snapshot.MachineName)}");
        sb.AppendLine();
        sb.AppendLine($"- **Overall Status:** {snapshot.OverallStatus}");
        sb.AppendLine($"- **OS:** {EscapeMarkdown(snapshot.OsInfo.Edition)} {EscapeMarkdown(snapshot.OsInfo.Version)} (Build {EscapeMarkdown(snapshot.OsInfo.Build)}) · Lifecycle: {snapshot.OsInfo.LifecycleStatus}");
        sb.AppendLine($"- **Scanned:** {snapshot.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} ({snapshot.DurationMs} ms)");
        sb.AppendLine($"- **Hardware:** {EscapeMarkdown(snapshot.HardwareInfo.Manufacturer)} {EscapeMarkdown(snapshot.HardwareInfo.Model)} · {EscapeMarkdown(snapshot.HardwareInfo.CpuName)} · {snapshot.HardwareInfo.TotalMemoryGb:F1} GB RAM");
        sb.AppendLine($"- **Software Discovered:** {snapshot.SoftwareInventory.Applications.Count} ({snapshot.SoftwareInventory.Overlaps.Count} overlaps)");
        sb.AppendLine($"- **Pending Updates:** {snapshot.Updates.PendingUpdates.Count} (Online check: {snapshot.Updates.OnlineChecksPerformed})");
        sb.AppendLine();

        sb.AppendLine("## Findings");
        if (snapshot.Findings.Count == 0)
        {
            sb.AppendLine("No findings detected.");
        }
        else
        {
            foreach (var f in snapshot.Findings)
            {
                sb.AppendLine($"- **[{f.Severity}] {EscapeMarkdown(f.Title)}** — {EscapeMarkdown(f.PlainSummary)}");
                sb.AppendLine($"  - *Recommendation:* {EscapeMarkdown(f.Recommendation)}");
            }
        }
        sb.AppendLine();

        if (trends is { Indicators.Count: > 0 })
        {
            sb.AppendLine("## Historical Trends");
            foreach (var t in trends.Indicators)
            {
                sb.AppendLine($"- **{EscapeMarkdown(t.Metric)} ({EscapeMarkdown(t.Direction)}):** {EscapeMarkdown(t.Detail)}");
            }
            sb.AppendLine();
        }

        if (diff is not null)
        {
            sb.AppendLine("## Changes Since Previous Scan");
            sb.AppendLine($"- Added: {diff.AddedApplications.Count}, Removed: {diff.RemovedApplications.Count}, Updated: {diff.UpdatedApplications.Count}, New Findings: {diff.NewFindings.Count}, Resolved: {diff.ResolvedFindings.Count}");
            sb.AppendLine();
        }

        sb.AppendLine("## Recent Audit Events");
        foreach (var a in auditEvents.Take(15))
        {
            sb.AppendLine($"- `{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm}` **{EscapeMarkdown(a.Action)}** on `{EscapeMarkdown(a.Target)}` -> {EscapeMarkdown(a.Result)}");
        }

        return PrivacyScrubber.Scrub(sb.ToString(), snapshot.MachineName, anonymizePersonalInfo);
    }

    public static void ExportSupportBundleZip(
        string zipPath,
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        ILocalGuardLogger? logger = null,
        bool anonymizePersonalInfo = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(zipPath);
        ArgumentNullException.ThrowIfNull(snapshot);

        var dir = Path.GetDirectoryName(zipPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);

        var tmpZip = $"{zipPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var archive = ZipFile.Open(tmpZip, ZipArchiveMode.Create))
            {
                WriteZipEntry(archive, "report.html", ExportHtml(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));
                WriteZipEntry(archive, "ai-brief.json", ExportAiBriefJson(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));
                WriteZipEntry(archive, "ai-brief-prompt.txt", ExportAiBriefPrompt(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));
                WriteZipEntry(archive, "report.txt", ExportPlainText(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));
                WriteZipEntry(archive, "scan.json", ExportJson(snapshot, anonymizePersonalInfo));
                WriteZipEntry(archive, "inventory.csv", ExportCsvInventory(snapshot, anonymizePersonalInfo));
                WriteZipEntry(archive, "summary.md", ExportMarkdownSummary(snapshot, auditEvents, diff, trends, anonymizePersonalInfo));
                WriteZipEntry(archive, "audit.json", ScrubbedJson(auditEvents, snapshot.MachineName, anonymizePersonalInfo));
                if (logger is not null)
                {
                    var logLines = logger.ReadRecentEntries(400)
                        .Select(line => PrivacyScrubber.Scrub(line, snapshot.MachineName, anonymizePersonalInfo))
                        .ToList();
                    if (logLines.Count > 0)
                    {
                        WriteZipEntry(archive, "application.jsonl", string.Join(Environment.NewLine, logLines));
                    }
                }
            }

            File.Move(tmpZip, zipPath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tmpZip)) File.Delete(tmpZip); } catch { /* Best-effort temp cleanup */ }
        }
    }

    public static string ExportHtml(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizeAiBrief = true) =>
        HtmlReportBuilder.BuildHtml(snapshot, auditEvents, diff, trends, anonymizeAiBrief);

    public static string ExportPlainText(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var sb = new StringBuilder();
        sb.AppendLine("========================================================================");
        sb.AppendLine($"LOCALGUARD DEVICE HEALTH & SECURITY REPORT - {SecretRedactor.Redact(snapshot.MachineName)}");
        sb.AppendLine("========================================================================");
        sb.AppendLine($"Overall Status : {snapshot.OverallStatus}");
        sb.AppendLine($"OS             : {snapshot.OsInfo.Edition} {snapshot.OsInfo.Version} (Build {snapshot.OsInfo.Build}) [{snapshot.OsInfo.LifecycleStatus}]");
        sb.AppendLine($"Scanned (Local): {snapshot.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} ({snapshot.DurationMs} ms)");
        sb.AppendLine($"Hardware       : {snapshot.HardwareInfo.Manufacturer} {snapshot.HardwareInfo.Model} | {snapshot.HardwareInfo.CpuName} | {snapshot.HardwareInfo.TotalMemoryGb:F1} GB RAM");
        sb.AppendLine($"Software       : {snapshot.SoftwareInventory.Applications.Count} apps | {snapshot.SoftwareInventory.Overlaps.Count} overlap(s) | {snapshot.Updates.PendingUpdates.Count} pending updates");
        sb.AppendLine($"Knowledge Graph: {snapshot.KnowledgeGraph.Nodes.Count} nodes | {snapshot.KnowledgeGraph.Edges.Count} edges | {snapshot.KnowledgeGraph.CompatibilityWarnings.Count} compat warning(s)");
        sb.AppendLine();

        sb.AppendLine("[SECURITY CHECKS]");
        foreach (var c in snapshot.SecurityPosture.Checks)
        {
            sb.AppendLine($"- [{c.Status}] {c.Title}: {SecretRedactor.Redact(c.PlainSummary)}");
        }
        sb.AppendLine();

        sb.AppendLine("[FINDINGS & RECOMMENDATIONS]");
        if (snapshot.Findings.Count == 0)
        {
            sb.AppendLine("No diagnostic or security findings detected.");
        }
        else
        {
            foreach (var f in snapshot.Findings)
            {
                sb.AppendLine($"* [{f.Severity}] {f.Title}");
                sb.AppendLine($"  Summary: {SecretRedactor.Redact(f.PlainSummary)}");
                sb.AppendLine($"  Action : {SecretRedactor.Redact(f.Recommendation)}");
            }
        }
        sb.AppendLine();

        if (snapshot.Updates.PendingUpdates.Count > 0)
        {
            sb.AppendLine("[PENDING UPDATES]");
            foreach (var u in snapshot.Updates.PendingUpdates.Take(40))
            {
                sb.AppendLine($"- [{u.Source}] {u.Name} ({u.Id}): {u.CurrentVersion} -> {u.AvailableVersion}");
            }
            sb.AppendLine();
        }

        if (diff is not null)
        {
            sb.AppendLine("[CHANGES SINCE PREVIOUS SCAN]");
            sb.AppendLine($"Added: {diff.AddedApplications.Count}, Removed: {diff.RemovedApplications.Count}, Updated: {diff.UpdatedApplications.Count}, New Findings: {diff.NewFindings.Count}, Resolved: {diff.ResolvedFindings.Count}");
            sb.AppendLine();
        }

        if (trends is { Indicators.Count: > 0 })
        {
            sb.AppendLine("[TRENDS]");
            foreach (var t in trends.Indicators)
            {
                sb.AppendLine($"- {t.Metric} ({t.Direction}): {t.Detail}");
            }
            sb.AppendLine();
        }

        sb.AppendLine("[RECENT AUDIT LOG]");
        foreach (var a in auditEvents.Take(20))
        {
            sb.AppendLine($"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm} | {a.Action} | {SecretRedactor.Redact(a.Target)} | {SecretRedactor.Redact(a.Result)}");
        }

        sb.AppendLine();
        sb.AppendLine("Generated 100% locally by LocalGuard. Zero telemetry.");
        return PrivacyScrubber.Scrub(sb.ToString(), snapshot.MachineName, anonymizePersonalInfo);
    }

    /// <summary>
    /// Generates a self-contained, strictly valid multi-page PDF 1.4 document using standard
    /// Type1 Helvetica fonts with zero third-party PDF dependencies.
    /// </summary>
    public static byte[] ExportPdfBytes(
        DeviceScanSnapshot snapshot,
        IReadOnlyList<AuditRecord> auditEvents,
        SnapshotDiff? diff = null,
        TrendReport? trends = null,
        bool anonymizePersonalInfo = true)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var plain = ExportPlainText(snapshot, auditEvents, diff, trends, anonymizePersonalInfo);
        var wrappedLines = WrapTextLines(plain, 78);

        const int linesPerPage = 48;
        var pages = new List<List<string>>();
        for (var i = 0; i < wrappedLines.Count; i += linesPerPage)
        {
            pages.Add(wrappedLines.Skip(i).Take(linesPerPage).ToList());
        }
        if (pages.Count == 0) pages.Add(["LocalGuard Device Report (Empty)"]);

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
                streamSb.Append('(').Append(EscapePdfString(ToAsciiSafe(line))).AppendLine(") Tj");
                streamSb.AppendLine("T*");
            }
            streamSb.Append("ET");

            var streamText = streamSb.ToString();
            var streamLen = Encoding.ASCII.GetByteCount(streamText);
            objects[contentObjId] = $"<< /Length {streamLen} >>\nstream\n{streamText}\nendstream";
            objects[pageObjId] = $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {contentObjId} 0 R >>";
        }

        objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
        objects[2] = $"<< /Type /Pages /Kids [{string.Join(" ", pageRefs)}] /Count {pageRefs.Count} >>";
        objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

        using var ms = new MemoryStream();
        void WriteAscii(string s)
        {
            var bytes = Encoding.ASCII.GetBytes(s);
            ms.Write(bytes, 0, bytes.Length);
        }

        WriteAscii("%PDF-1.4\n");
        // Write 4 high-bit (>0x80) binary marker bytes verbatim per PDF 1.4 §3.4.1 (ASCII encoding would mangle to '?')
        ms.Write([0x25, 0xE2, 0xE3, 0xCF, 0xD3, 0x0A]);
        var totalObjects = objects.Count;
        var offsets = new long[totalObjects + 1];

        for (var id = 1; id <= totalObjects; id++)
        {
            offsets[id] = ms.Position;
            WriteAscii($"{id} 0 obj\n{objects[id]}\nendobj\n");
        }

        var xrefOffset = ms.Position;
        WriteAscii($"xref\n0 {totalObjects + 1}\n");
        WriteAscii("0000000000 65535 f \n");
        for (var id = 1; id <= totalObjects; id++)
        {
            WriteAscii($"{offsets[id]:D10} 00000 n \n");
        }

        WriteAscii("trailer\n");
        WriteAscii($"<< /Size {totalObjects + 1} /Root 1 0 R >>\n");
        WriteAscii($"startxref\n{xrefOffset}\n%%EOF\n");
        return ms.ToArray();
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
                result.Add(raw.Substring(idx, len));
                idx += len;
            }
        }
        return result;
    }

    private static string ToAsciiSafe(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            sb.Append(ch is >= ' ' and <= '~' ? ch : ch == '·' ? '|' : ' ');
        }
        return sb.ToString();
    }

    private static string EscapePdfString(string value) =>
        value.Replace(@"\", @"\\", StringComparison.Ordinal)
             .Replace("(", @"\(", StringComparison.Ordinal)
             .Replace(")", @"\)", StringComparison.Ordinal);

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

    private static string EscapeMarkdown(string? value)
    {
        var clean = SecretRedactor.Redact(value);
        return clean.Replace("`", @"\`", StringComparison.Ordinal)
                    .Replace("<", "&lt;", StringComparison.Ordinal)
                    .Replace(">", "&gt;", StringComparison.Ordinal);
    }
}
