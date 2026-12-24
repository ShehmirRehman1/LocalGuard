using Xunit;
using System.Text.Json;
using LocalGuard.Core.Logging;

namespace LocalGuard.Tests;

public sealed class HonestLogTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-log-{Guid.NewGuid():N}");

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }

    [Fact]
    public void Lines_are_numbered_and_carry_the_session_run_and_check()
    {
        var logger = new RotatingFileLogger(_dir);
        using (RunContext.Begin("run-1", logger, stop: TestContext.Current.CancellationToken))
        {
            logger.Info("Scanner", "one");
            logger.Log(new LogEvent(LogLevel.Warn, "check.end", "Checks", "two") { Check = "os.identity", Outcome = "Partial", DurationMs = 12 });
        }
        logger.Info("Scanner", "three");

        var lines = Read(logger);
        Assert.Equal([1, 2, 3], lines.Select(l => l.GetProperty("seq").GetInt64()));
        Assert.Single(lines.Select(l => l.GetProperty("session").GetString()).Distinct());
        Assert.Equal("run-1", lines[0].GetProperty("run").GetString());
        Assert.False(lines[2].TryGetProperty("run", out _));
        Assert.Equal("check.end", lines[1].GetProperty("event").GetString());
        Assert.Equal("os.identity", lines[1].GetProperty("check").GetString());
        Assert.Equal("Partial", lines[1].GetProperty("outcome").GetString());
        Assert.Equal(12, lines[1].GetProperty("ms").GetInt64());
    }

    [Fact]
    public void Lines_that_cannot_be_written_are_counted_and_reported_once_writing_works_again()
    {
        var logger = new RotatingFileLogger(_dir);
        logger.Info("A", "before");
        var file = Assert.Single(Directory.GetFiles(_dir));
        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            logger.Info("A", "lost 1");
            logger.Info("A", "lost 2");
        }

        Assert.Equal(2, logger.LostLines);
        Assert.False(string.IsNullOrWhiteSpace(logger.LastProblem));

        logger.Info("A", "after");

        var lines = Read(logger);
        var gap = Assert.Single(lines, l => l.GetProperty("event").GetString() == "log.gap");
        Assert.Contains("2", gap.GetProperty("message").GetString(), StringComparison.Ordinal);
        Assert.Equal("after", lines[^1].GetProperty("message").GetString());
        Assert.Equal(2, logger.LostLines);
    }

    [Fact]
    public void Logs_are_kept_for_ninety_days()
    {
        Directory.CreateDirectory(_dir);
        var kept = Path.Combine(_dir, "localguard-2026-01-01.jsonl");
        var old = Path.Combine(_dir, "localguard-2025-01-01.jsonl");
        File.WriteAllText(kept, "{}");
        File.WriteAllText(old, "{}");
        File.SetLastWriteTimeUtc(kept, DateTime.UtcNow.AddDays(-89));
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-91));

        _ = new RotatingFileLogger(_dir);

        Assert.True(File.Exists(kept));
        Assert.False(File.Exists(old));
    }

    [Fact]
    public void Recent_entries_span_more_than_one_day()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "localguard-2026-01-01.jsonl"), "{\"message\":\"yesterday\"}\n");
        var logger = new RotatingFileLogger(_dir);
        logger.Info("A", "today");

        var entries = logger.ReadRecentEntries();

        Assert.Equal(2, entries.Count);
        Assert.Contains("yesterday", entries[0], StringComparison.Ordinal);
    }

    private static List<JsonElement> Read(RotatingFileLogger logger) =>
        logger.ReadRecentEntries().Select(l => JsonSerializer.Deserialize<JsonElement>(l)).ToList();
}
