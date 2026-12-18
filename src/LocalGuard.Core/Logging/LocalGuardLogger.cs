using System.Globalization;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;

namespace LocalGuard.Core.Logging;

public interface ILocalGuardLogger
{
    void Info(string component, string message);
    void Warn(string component, string message, Exception? ex = null);
#pragma warning disable CA1716
    void Error(string component, string message, Exception? ex = null);
#pragma warning restore CA1716
    void LogAdapterDiagnostic(AdapterHealthRecord record);
    IReadOnlyList<string> ReadRecentEntries(int maxLines = 250);
}

public sealed class NullLocalGuardLogger : ILocalGuardLogger
{
    public static readonly NullLocalGuardLogger Instance = new();
    private NullLocalGuardLogger() { }

    public void Info(string component, string message) { }
    public void Warn(string component, string message, Exception? ex = null) { }
    public void Error(string component, string message, Exception? ex = null) { }
    public void LogAdapterDiagnostic(AdapterHealthRecord record) { }
    public IReadOnlyList<string> ReadRecentEntries(int maxLines = 250) => [];
}

public sealed class RotatingFileLogger : ILocalGuardLogger
{
    private const long MaxReadBytes = 8 * 1024 * 1024;

    private static readonly JsonSerializerOptions LineOptions = new()
    {
        WriteIndented = false,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly Lock _lock = new();
    private readonly int _retentionDays;
    private string _lastPrunedDay = string.Empty;

    public string LogDirectory { get; }

    public RotatingFileLogger(string? logDirectory = null, int retentionDays = 14)
    {
        LogDirectory = logDirectory ?? Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "logs");
        _retentionDays = Math.Max(1, retentionDays);
        Directory.CreateDirectory(LogDirectory);
        PruneOldLogs();
    }

    public void Info(string component, string message) => Write("INFO", component, message, null);
    public void Warn(string component, string message, Exception? ex = null) => Write("WARN", component, message, ex);
#pragma warning disable CA1716
    public void Error(string component, string message, Exception? ex = null) => Write("ERROR", component, message, ex);
#pragma warning restore CA1716

    public void LogAdapterDiagnostic(AdapterHealthRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        var level = record.Succeeded ? "INFO" : "WARN";
        var msg = $"Adapter={record.AdapterId} Phase={record.Phase} Succeeded={record.Succeeded} DurationMs={record.DurationMs} Items={record.ItemCount}" +
                  (string.IsNullOrWhiteSpace(record.ErrorMessage) ? string.Empty : $" Error={record.ErrorMessage}");
        Write(level, "AdapterHealth", msg, null);
    }

    public IReadOnlyList<string> ReadRecentEntries(int maxLines = 250)
    {
        var boundedMax = Math.Clamp(maxLines, 0, 10_000);
        if (boundedMax == 0) return [];

        lock (_lock)
        {
            if (!Directory.Exists(LogDirectory)) return [];
            var latestFile = Directory.EnumerateFiles(LogDirectory, "localguard-*.jsonl")
                .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();

            if (latestFile is null) return [];

            try
            {
                using var fs = new FileStream(latestFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (fs.Length > MaxReadBytes)
                {
                    fs.Seek(-MaxReadBytes, SeekOrigin.End);
                }

                using var reader = new StreamReader(fs, Encoding.UTF8);
                if (fs.Position > 0)
                {
                    // Discard partial leading line after seek
                    reader.ReadLine();
                }

                var queue = new Queue<string>(boundedMax + 1);
                while (reader.ReadLine() is { } line)
                {
                    if (queue.Count == boundedMax)
                    {
                        queue.Dequeue();
                    }
                    queue.Enqueue(line);
                }

                return queue.ToArray();
            }
            catch
            {
                return [];
            }
        }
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
                    if (File.GetLastWriteTimeUtc(file) < cutoff.UtcDateTime)
                    {
                        File.Delete(file);
                    }
                }
                catch
                {
                    // File may be held open by concurrent process
                }
            }
        }
    }

    private void Write(string level, string component, string message, Exception? ex)
    {
        var nowUtc = DateTimeOffset.UtcNow;
        var dayKey = nowUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        if (!string.Equals(_lastPrunedDay, dayKey, StringComparison.Ordinal))
        {
            _lastPrunedDay = dayKey;
            PruneOldLogs(nowUtc);
        }

        var entry = new
        {
            ts = nowUtc.ToString("O", CultureInfo.InvariantCulture),
            level,
            component = SecretRedactor.Redact(component),
            message = SecretRedactor.Redact(message),
            exception = ex is null ? null : SecretRedactor.Redact($"{ex.GetType().Name}: {ex.Message}")
        };

        var jsonLine = JsonSerializer.Serialize(entry, LineOptions);
        var path = Path.Combine(LogDirectory, $"localguard-{dayKey}.jsonl");

        lock (_lock)
        {
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    Directory.CreateDirectory(LogDirectory);
                    using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    using var sw = new StreamWriter(fs, new UTF8Encoding(false));
                    sw.WriteLine(jsonLine);
                    return;
                }
                catch when (attempt == 0)
                {
                    Thread.Sleep(15);
                }
                catch
                {
                    return;
                }
            }
        }
    }
}
