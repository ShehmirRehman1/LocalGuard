using System.Text.RegularExpressions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Lines of the log, and what an empty list on a page may say.</summary>
public sealed class LogLineTests
{
    [Fact]
    public void A_log_line_is_read_back_in_full()
    {
        var line = LogLine.Parse("""{"ts":"2026-01-02T03:04:05.000+00:00","session":"a","seq":1,"level":"WARN","event":"check.end","component":"Scan","message":"Firewall done","run":"r1","check":"security.firewall","outcome":"Partial","ms":12,"exception":"IOException: x"}""");

        Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), line.Time);
        Assert.Equal(LogLevel.Warn, line.Level);
        Assert.Equal("Firewall done", line.Message);
        Assert.Equal("check.end · check security.firewall · Partial · 12 ms · scan r1 · IOException: x", line.Detail);
    }

    [Theory]
    [InlineData("half a li")]
    [InlineData("""{"ts":"2026-01-02T03:04:05Z"}""")]
    [InlineData("[1]")]
    [InlineData("")]
    public void A_damaged_log_line_is_shown_and_never_dropped(string raw)
    {
        var line = LogLine.Parse(raw);

        Assert.Equal(raw, line.Message);
        Assert.True(line.IsProblem);
        Assert.Contains("damaged", line.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"level":"INFO","component":"A","message":"m","ms":"text"}""")]
    [InlineData("""{"level":"INFO","component":"A","message":"m","ms":1.5}""")]
    public void A_strange_duration_does_not_hide_the_line(string raw) => Assert.Equal("m", LogLine.Parse(raw).Message);

    [Fact]
    public void An_empty_list_says_none_only_when_the_check_finished()
    {
        static string Say(ScanCoverage coverage) => LocalGuard.App.Pages.PageParts.Empty(new DeviceScanSnapshot { Coverage = coverage }, "HardwareInfo.RecentCrashes", "No crashes.").Title;
        static ScanCoverage Crashes(CheckOutcome outcome) => new() { Checks = [new CheckRecord { Id = "hardware.crashes", Title = "Crashes", Outcome = outcome, Reason = "Access denied." }] };

        Assert.Equal("Not looked yet.", Say(new ScanCoverage()));
        Assert.Equal("No crashes.", Say(Crashes(CheckOutcome.Ok)));
        Assert.Contains("Access denied.", Say(Crashes(CheckOutcome.CouldNotCheck)), StringComparison.Ordinal);
    }

    [Fact]
    public void Every_empty_list_names_a_value_that_a_check_reads()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(folder.FullName, "LocalGuard.sln"))) folder = folder.Parent!;
        var facts = Directory.GetFiles(Path.Combine(folder.FullName, "src", "LocalGuard.App", "Pages"), "*.cs")
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), "\"(?<fact>(HardwareInfo|OsInfo|Diagnostics|SoftwareInventory|SecurityPosture|Updates|RecoveryInfo)\\.[A-Za-z.]+)\"", RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(5)))
            .Select(m => m.Groups["fact"].Value)
            .ToList();

        Assert.True(facts.Count >= 12, $"Only {facts.Count} were found.");
        Assert.All(facts, fact => Assert.Contains(ScanCheckCatalog.All, c => ScanCheckCatalog.Covers(c.Id, fact)));
    }
}
