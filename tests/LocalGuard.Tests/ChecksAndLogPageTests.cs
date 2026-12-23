using System.Globalization;
using System.Text.RegularExpressions;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The Checks and Log tabs in Activity, and the lines of detail shared by the other pages.</summary>
public sealed class ChecksAndLogPageTests
{
    private static CheckRecord Check(string title, string area, CheckOutcome outcome, string reason = "") =>
        new() { Id = title, Title = title, Area = area, Outcome = outcome, Reason = reason };

    private static ChecksViewModel Page(params CheckRecord[] checks)
    {
        var page = new ChecksViewModel();
        page.Show(new DeviceScanSnapshot { DurationMs = 61_500, Coverage = new ScanCoverage { Checks = [.. checks] } });
        return page;
    }

    private static string Text(Avalonia.Data.Converters.IValueConverter line, object value) =>
        (string)line.Convert(value, typeof(string), null, CultureInfo.InvariantCulture)!;

    [Fact]
    public void Every_check_is_listed_with_what_needs_attention_first()
    {
        var page = Page(
            Check("Alpha", "Security", CheckOutcome.Ok), Check("Beta", "Security", CheckOutcome.Skipped, "Turned off."),
            Check("Gamma", "Security", CheckOutcome.CouldNotCheck, "Access denied."), Check("Delta", "Security", CheckOutcome.Problem),
            Check("Epsilon", "Updates", CheckOutcome.Ok));

        Assert.Equal(["Security", "Updates"], page.Groups.Select(g => g.Area));
        Assert.Equal(["Delta", "Gamma", "Alpha", "Beta"], page.Groups[0].Rows.Select(r => r.Title));
        Assert.Equal("1 with problems · 1 not fully checked · 1 finished · 1 left out", page.Groups[0].Summary);
        Assert.Contains("Access denied.", page.Groups[0].Rows[1].Explanation, StringComparison.Ordinal);
        Assert.Equal(ScanCheckCatalog.NeverChecked, page.NeverChecked);
    }

    [Fact]
    public void A_failed_check_shows_its_errors_limit_and_fix()
    {
        var check = Check("Alpha", "Security", CheckOutcome.Partial, "One source failed.");
        check.Limit = "Only looks at one folder.";
        check.HowToFix = "Scan again.";
        check.Errors = ["Timeout after 5 s"];
        check.Items = 3;

        var row = Assert.Single(Assert.Single(Page(check).Groups).Rows);

        Assert.All(["One source failed.", "Only looks at one folder.", "Scan again.", "Timeout after 5 s"], text => Assert.Contains(text, row.Explanation, StringComparison.Ordinal));
        Assert.StartsWith("3 read", row.Facts, StringComparison.Ordinal);
        Assert.Equal(HealthStatus.AttentionRequired, row.Status);
    }

    [Theory]
    [InlineData("Problems found", "Delta")]
    [InlineData("Not fully checked", "Gamma")]
    [InlineData("Finished", "Alpha,Delta")]
    [InlineData("Left out", "Beta")]
    public void Checks_can_be_filtered_by_result(string filter, string expected)
    {
        var page = Page(
            Check("Alpha", "Security", CheckOutcome.Ok), Check("Beta", "Security", CheckOutcome.NotApplicable),
            Check("Gamma", "Security", CheckOutcome.NotRun), Check("Delta", "Security", CheckOutcome.Problem));

        page.SelectedFilter = filter;

        Assert.Equal(expected.Split(','), page.Groups.SelectMany(g => g.Rows).Select(r => r.Title).Order(StringComparer.Ordinal));
        Assert.True(page.Groups[0].IsOpen);
    }

    [Fact]
    public void Search_that_finds_nothing_says_so()
    {
        var page = Page(Check("Alpha", "Security", CheckOutcome.Ok));

        page.SearchQuery = "zzz";
        Assert.True(page.HasNoMatch);

        page.ClearSearchCommand.Execute(null);
        Assert.False(page.HasNoMatch);
        Assert.Single(page.Groups);
    }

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
    public async Task The_log_page_shows_the_newest_line_first_and_can_show_only_problems()
    {
        var folder = Directory.CreateTempSubdirectory("lg-log-page-").FullName;
        try
        {
            var logger = new RotatingFileLogger(folder);
            logger.Info("Scan", "first");
            logger.Warn("Scan", "second");
            logger.Info("Updates", "third");
            var page = new LogViewModel(logger, (_, _) => { });

            await page.ReloadAsync();
            Assert.Equal(["third", "second", "first"], page.Rows.Select(r => r.Message));
            Assert.True(page.CanOpenFolder);

            page.OnlyProblems = true;
            Assert.Equal("second", Assert.Single(page.Rows).Message);
            Assert.Equal("1 of the newest 3 lines · 1 warnings or errors", page.Summary);

            page.SearchQuery = "updates";
            Assert.Empty(page.Rows);
            Assert.Equal("No line matches.", page.EmptyText);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Details_say_what_is_unknown_instead_of_showing_zero()
    {
        var unread = Text(Details.Drive, new DiskHealthInfo { IsPhysicalDisk = true });
        var partly = Text(Details.Drive, new DiskHealthInfo { IsPhysicalDisk = true, HealthReadUtc = DateTimeOffset.UtcNow, SparePercent = 97, WriteErrorsUncorrected = 0 });

        Assert.Contains("were not read", unread, StringComparison.Ordinal);
        Assert.Contains("97% spare blocks left", partly, StringComparison.Ordinal);
        Assert.Contains("read errors not reported", partly, StringComparison.Ordinal);
        Assert.Contains("0 write errors", partly, StringComparison.Ordinal);
        Assert.Contains("not given", Text(Details.Released, new PendingUpdateItem()), StringComparison.Ordinal);
    }

    [Fact]
    public void An_empty_list_says_none_only_when_the_check_finished()
    {
        const string text = "HardwareInfo.RecentCrashes|No crashes.";
        static ScanCoverage Crashes(CheckOutcome outcome) => new() { Checks = [new CheckRecord { Id = "hardware.crashes", Title = "Crashes", Outcome = outcome, Reason = "Access denied." }] };
        static T Say<T>(Avalonia.Data.Converters.IValueConverter line, ScanCoverage coverage, string parameter) => (T)line.Convert(coverage, typeof(T), parameter, CultureInfo.InvariantCulture)!;

        Assert.Equal("Not checked yet.", Say<string>(Details.Empty, new ScanCoverage(), text));
        Assert.Equal("No crashes.", Say<string>(Details.Empty, Crashes(CheckOutcome.Ok), text));
        Assert.Contains("Access denied.", Say<string>(Details.Empty, Crashes(CheckOutcome.CouldNotCheck), text), StringComparison.Ordinal);
        Assert.False(Say<bool>(Details.IsKnown, Crashes(CheckOutcome.CouldNotCheck), "HardwareInfo.RecentCrashes"));
        Assert.True(Say<bool>(Details.IsKnown, Crashes(CheckOutcome.Ok), "HardwareInfo.RecentCrashes"));
    }

    [Fact]
    public void Every_empty_list_names_a_value_that_a_check_reads()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(folder.FullName, "LocalGuard.sln"))) folder = folder.Parent!;
        var facts = Directory.GetFiles(Path.Combine(folder.FullName, "src", "LocalGuard.App", "Views"), "*.axaml")
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), @"Details\.(?:Empty|IsKnown)\}, ConverterParameter='?(?<fact>[A-Za-z.]+)", RegexOptions.None, TimeSpan.FromSeconds(5)))
            .Select(m => m.Groups["fact"].Value)
            .ToList();

        Assert.True(facts.Count >= 19, $"Only {facts.Count} were found.");
        Assert.All(facts, fact => Assert.Contains(ScanCheckCatalog.All, c => ScanCheckCatalog.Covers(c.Id, fact)));
    }

    [Fact]
    public void Holes_used_in_attacks_are_named_first()
    {
        var match = new VulnerabilityAdvisoryMatch { CveIds = ["CVE-2026-0001", "CVE-2026-0002"], ExploitedCveIds = ["CVE-2026-0002"], FixedInVersion = "2.0" };

        Assert.Equal($"Used in attacks: CVE-2026-0002{Environment.NewLine}CVE-2026-0001", Text(Details.HoleNumbers, match));
        Assert.Contains("1 used in attacks", Text(Details.HoleCount, match), StringComparison.Ordinal);
        Assert.StartsWith("Fixed in version 2.0", Text(Details.Hole, match), StringComparison.Ordinal);
    }
}
