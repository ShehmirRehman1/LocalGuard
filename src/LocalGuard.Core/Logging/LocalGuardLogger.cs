using LocalGuard.Core.Guide;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;

namespace LocalGuard.Core.Logging;

public enum LogLevel
{
    Info,
    Warn,
    Error
}

/// <summary>One line of the log. See docs/HONEST_RECORDS.md for what must be recorded.</summary>
/// <param name="Name">What kind of event this is, for example "check.end". Stays the same when the wording of the message changes.</param>
public sealed record LogEvent(LogLevel Level, string Name, string Component, string Message)
{
    public string? Run { get; init; }
    public string? Check { get; init; }
    public string? Outcome { get; init; }
    public long? DurationMs { get; init; }
    public Exception? Exception { get; init; }
}

public interface ILocalGuardLogger
{
    void Log(LogEvent entry);
    IReadOnlyList<string> ReadRecentEntries(int maxLines = 250);

    /// <summary>Where the log files are, or null when nothing is written to disk.</summary>
    string? LogDirectory => null;

    /// <summary>Lines that could not be written since this app started.</summary>
    long LostLines => 0;

    /// <summary>Why the log could not be written or read the last time that happened, or null.</summary>
    string? LastProblem => null;
}

public static class LocalGuardLoggerExtensions
{
    public static void Info(this ILocalGuardLogger logger, string component, string message) =>
        Write(logger, LogLevel.Info, component, message, null);

    /// <summary>Records something that went wrong. With an exception, the check that is running is marked as not fully answered.</summary>
    public static void Warn(this ILocalGuardLogger logger, string component, string message, Exception? ex = null) =>
        Write(logger, LogLevel.Warn, component, message, ex);

    public static void Error(this ILocalGuardLogger logger, string component, string message, Exception? ex = null) =>
        Write(logger, LogLevel.Error, component, message, ex);

    public static void LogAdapterDiagnostic(this ILocalGuardLogger logger, AdapterHealthRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        var msg = $"Adapter={record.AdapterId} Phase={record.Phase} Succeeded={record.Succeeded} DurationMs={record.DurationMs} Items={record.ItemCount}" +
                  (string.IsNullOrWhiteSpace(record.ErrorMessage) ? string.Empty : $" Error={record.ErrorMessage}");
        logger.Log(new LogEvent(record.Succeeded ? LogLevel.Info : LogLevel.Warn, "adapter", "AdapterHealth", msg) { DurationMs = record.DurationMs });
    }

    private static void Write(ILocalGuardLogger logger, LogLevel level, string component, string message, Exception? ex)
    {
        ArgumentNullException.ThrowIfNull(logger);
        if (ex is not null) RunContext.Current?.Check?.NoteFailure(message, ex);
        logger.Log(new LogEvent(level, "note", component, message) { Exception = ex });
    }
}

public sealed class NullLocalGuardLogger : ILocalGuardLogger
{
    public static readonly NullLocalGuardLogger Instance = new();
    private NullLocalGuardLogger() { }

    public void Log(LogEvent entry) { }
    public IReadOnlyList<string> ReadRecentEntries(int maxLines = 250) => [];
}

public sealed class RotatingFileLogger : ILocalGuardLogger
{
    public const int DefaultRetentionDays = 90;
    private const long MaxReadBytes = 8 * 1024 * 1024;

    private static readonly JsonSerializerOptions LineOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly Lock _lock = new();
    private readonly int _retentionDays;
    private readonly string _session = Guid.NewGuid().ToString("N")[..8];
    private string _lastPrunedDay = string.Empty;
    private long _sequence;
    private long _lostSinceLastLine;

    public string LogDirectory { get; }
    public long LostLines { get; private set; }
    public string? LastProblem { get; private set; }

    public RotatingFileLogger(string? logDirectory = null, int retentionDays = DefaultRetentionDays)
    {
        LogDirectory = logDirectory ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "logs");
        _retentionDays = Math.Max(1, retentionDays);
        try
        {
            Directory.CreateDirectory(LogDirectory);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Quiet: kept in LastProblem, because the log itself is what failed
            LastProblem = $"The log folder could not be created: {ex.Message}";
        }

        PruneOldLogs();
    }

    public IReadOnlyList<string> ReadRecentEntries(int maxLines = 250)
    {
        var remaining = Math.Clamp(maxLines, 0, 100_000);
        if (remaining == 0) return [];

        lock (_lock)
        {
            if (!Directory.Exists(LogDirectory)) return [];
            var newestFirst = new List<string[]>();
            foreach (var file in Directory.EnumerateFiles(LogDirectory, "localguard-*.jsonl").OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    var lines = ReadLastLines(file, remaining);
                    newestFirst.Add(lines);
                    remaining -= lines.Length;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Quiet: kept in LastProblem and shown in place of the lines
                    LastProblem = $"The log file {Path.GetFileName(file)} could not be read: {ex.Message}";
                    newestFirst.Add([JsonSerializer.Serialize(new { level = "ERROR", @event = "log.unreadable", component = "Log", message = LastProblem }, LineOptions)]);
                }

                if (remaining <= 0) break;
            }

            newestFirst.Reverse();
            return [.. newestFirst.SelectMany(l => l)];
        }
    }

    private static string[] ReadLastLines(string path, int maxLines)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var startsInsideLine = fs.Length > MaxReadBytes;
        if (startsInsideLine) fs.Seek(-MaxReadBytes, SeekOrigin.End);

        using var reader = new StreamReader(fs, Encoding.UTF8);
        if (startsInsideLine) reader.ReadLine();

        var queue = new Queue<string>();
        if (startsInsideLine) queue.Enqueue(JsonSerializer.Serialize(new { level = "WARN", @event = "log.cut", component = "Log", message = $"Only the newest {MaxReadBytes / 1024 / 1024} MB of {Path.GetFileName(path)} were read here. The file itself is complete." }, LineOptions));
        while (reader.ReadLine() is { } line)
        {
            if (queue.Count == maxLines) queue.Dequeue();
            queue.Enqueue(line);
        }

        return queue.ToArray();
    }

    public void PruneOldLogs(DateTimeOffset? nowOverride = null)
    {
        var cutoff = (nowOverride ?? DateTimeOffset.UtcNow).AddDays(-_retentionDays);
        lock (_lock)
        {
            if (!Directory.Exists(LogDirectory)) return;
            foreach (var file in Directory.EnumerateFiles(LogDirectory, "localguard-*.jsonl"))
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(file) < cutoff.UtcDateTime) File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Quiet: kept in LastProblem, because the log itself is what failed
                    LastProblem = $"An old log file could not be deleted: {ex.Message}";
                }
            }
        }
    }

    public void Log(LogEvent entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var now = DateTimeOffset.UtcNow;
        var day = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (!string.Equals(_lastPrunedDay, day, StringComparison.Ordinal))
        {
            _lastPrunedDay = day;
            PruneOldLogs(now);
        }

        var context = RunContext.Current;
        entry = entry with { Run = entry.Run ?? context?.RunId, Check = entry.Check ?? context?.Check?.Id };
        lock (_lock)
        {
            var path = Path.Combine(LogDirectory, $"localguard-{day}.jsonl");
            var text = new StringBuilder();
            var next = _sequence;
            if (_lostSinceLastLine > 0)
            {
                text.AppendLine(ToLine(now, ++next, new LogEvent(LogLevel.Error, "log.gap", "Log", $"{Words.Count(_lostSinceLastLine, "line")} before this one could not be written: {LastProblem}")));
            }

            text.AppendLine(ToLine(now, ++next, entry));
            if (TryAppend(path, text.ToString()))
            {
                _sequence = next;
                _lostSinceLastLine = 0;
                return;
            }

            _lostSinceLastLine++;
            LostLines++;
        }
    }

    private bool TryAppend(string path, string text)
    {
        for (var attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                Directory.CreateDirectory(LogDirectory);
                using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read); // One writer at a time, so two LocalGuard programs cannot overwrite each other
                fs.Write(new UTF8Encoding(false).GetBytes(text));
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Quiet: tried again, then counted in LostLines and written as a gap
                LastProblem = ex.Message;
                Thread.Sleep(15);
            }
        }

        return false;
    }

    private string ToLine(DateTimeOffset now, long sequence, LogEvent entry) => JsonSerializer.Serialize(new
    {
        ts = now.ToString("O", CultureInfo.InvariantCulture),
        session = _session,
        seq = sequence,
        level = entry.Level.ToString().ToUpperInvariant(),
        @event = entry.Name,
        component = SecretRedactor.Redact(entry.Component),
        message = SecretRedactor.Redact(entry.Message),
        run = entry.Run,
        check = entry.Check,
        outcome = entry.Outcome,
        ms = entry.DurationMs,
        exception = entry.Exception is null ? null : SecretRedactor.Redact($"{entry.Exception.GetType().Name}: {entry.Exception.Message}")
    }, LineOptions);
}
