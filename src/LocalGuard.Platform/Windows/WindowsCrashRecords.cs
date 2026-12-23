using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Updates;
using LocalGuard.Platform.Universal;

namespace LocalGuard.Platform.Windows;

public interface ICrashRecords
{
    /// <summary>Crashes since this moment, or null when the records cannot be read. <c>KeptSince</c> is the oldest entry Windows still has.</summary>
    Task<(IReadOnlyList<CrashRecord> Crashes, DateTimeOffset? KeptSince)?> ReadAsync(DateTimeOffset since, CancellationToken ct);
}

/// <summary>Reads which programs crashed from the Windows event log. The entry names the exact program file and when it was started.</summary>
public sealed class WindowsCrashRecords(ILocalGuardLogger logger) : ICrashRecords
{
    private const string MostEntries = "/c:500";
    private const int TimeoutMs = 15000;

    public async Task<(IReadOnlyList<CrashRecord> Crashes, DateTimeOffset? KeptSince)?> ReadAsync(DateTimeOffset since, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return null;
        var from = since.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var query = $"*[System[Provider[@Name='Application Error'] and (EventID=1000) and TimeCreated[@SystemTime>='{from}']]]";
        var crashes = await ReadEventsAsync([$"/q:{query}", "/rd:true", MostEntries], ct).ConfigureAwait(false);
        var oldest = await ReadEventsAsync(["/rd:false", "/c:1"], ct).ConfigureAwait(false);
        return crashes is null ? null : (crashes.Select(Parse).OfType<CrashRecord>().ToList(), oldest is [var first, ..] ? TimeOf(first) : null);
    }

    private async Task<List<XElement>?> ReadEventsAsync(IReadOnlyList<string> arguments, CancellationToken ct)
    {
        var result = await ProcessRunner.RunAsync("wevtutil.exe", ["qe", "Application", .. arguments, "/f:xml"], TimeoutMs, ct).ConfigureAwait(false);
        if (!result.Started || result.TimedOut || result.ExitCode != 0)
        {
            logger.Warn("Crashes", $"The Windows event log could not be read ({ProcessRunner.Describe(result)})");
            return null;
        }

        try
        {
            return ReadXml(result.StdOut);
        }
        catch (XmlException ex)
        {
            logger.Warn("Crashes", "The Windows event log has an entry that could not be read", ex);
            return null;
        }
    }

    /// <summary>The tool writes one entry after the other, without anything around them.</summary>
    internal static List<XElement> ReadXml(string text)
    {
        using var reader = XmlReader.Create(new StringReader(text), new XmlReaderSettings { ConformanceLevel = ConformanceLevel.Fragment, DtdProcessing = DtdProcessing.Prohibit, CheckCharacters = false });
        var events = new List<XElement>();
        reader.MoveToContent();
        while (!reader.EOF)
        {
            if (reader.NodeType == XmlNodeType.Element) events.Add((XElement)XNode.ReadFrom(reader));
            else reader.Read();
        }

        return events;
    }

    internal static CrashRecord? Parse(XElement entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string? Value(string name) => entry.Descendants().FirstOrDefault(e => e.Name.LocalName == "Data" && (string?)e.Attribute("Name") == name)?.Value;

        var program = Value("AppPath");
        var started = Value("ProcessCreationTime")?.Replace("0x", string.Empty, StringComparison.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(program) || TimeOf(entry) is not { } time ||
            !long.TryParse(started, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var ticks) || ticks <= 0 || ticks > time.ToFileTime()) return null;
        return new CrashRecord(time, DateTimeOffset.FromFileTime(ticks).ToUniversalTime(), program, Value("ExceptionCode") ?? "unknown");
    }

    private static DateTimeOffset? TimeOf(XElement entry) =>
        DateTimeOffset.TryParse((string?)entry.Descendants().FirstOrDefault(e => e.Name.LocalName == "TimeCreated")?.Attribute("SystemTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ? time : null;
}
