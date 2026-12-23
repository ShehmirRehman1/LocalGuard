using Xunit;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;

namespace LocalGuard.Tests;

public sealed class ScanLedgerTests
{
    private readonly ScanLedger _ledger = new(CheckPlatforms.Windows);

    private CheckRecord Run(string id, Action<CheckScope> body)
    {
        using (RunContext.Begin("run", NullLocalGuardLogger.Instance, _ledger)) Checks.Run(id, body);
        return Get(id);
    }

    private CheckRecord Get(string id) => _ledger.ToCoverage().Checks.Single(c => c.Id == id);

    [Fact]
    public void A_check_that_never_reports_back_is_a_visible_gap()
    {
        var coverage = _ledger.ToCoverage();

        Assert.Equal(ScanCheckCatalog.For(CheckPlatforms.Windows).Count(), coverage.Checks.Count);
        Assert.All(coverage.Checks, c => Assert.True(c.IsGap));
        Assert.False(coverage.IsComplete);
    }

    [Fact]
    public void Finishing_without_trouble_is_ok_when_judged_and_information_when_not()
    {
        Assert.Equal(CheckOutcome.Ok, Run("hardware.crashes", s => s.Found(0)).Outcome);
        Assert.Equal(CheckOutcome.InfoOnly, Run("hardware.processor", _ => { }).Outcome);
        Assert.Equal(0, Get("hardware.crashes").Items);
    }

    [Fact]
    public void A_crash_inside_one_check_is_recorded_and_the_scan_goes_on()
    {
        var record = Run("hardware.crashes", _ => throw new InvalidOperationException("broken"));

        Assert.Equal(CheckOutcome.CouldNotCheck, record.Outcome);
        Assert.Contains("broken", record.Reason, StringComparison.Ordinal);
        Assert.Single(record.Errors);
    }

    [Fact]
    public void A_logged_error_makes_the_check_incomplete_without_any_extra_code()
    {
        var none = Run("hardware.crashes", _ => NullLocalGuardLogger.Instance.Warn("X", "query failed", new IOException("gone")));
        var some = Run("hardware.drivers", s =>
        {
            s.Found(3);
            NullLocalGuardLogger.Instance.Warn("X", "one failed", new IOException("gone"));
        });

        Assert.Equal(CheckOutcome.CouldNotCheck, none.Outcome);
        Assert.Equal(CheckOutcome.Partial, some.Outcome);
        Assert.Contains("gone", some.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void An_error_does_not_count_when_another_way_gave_the_answer_but_stays_on_record()
    {
        var record = Run("os.uptime", s =>
        {
            NullLocalGuardLogger.Instance.Warn("X", "first way failed", new IOException("gone"));
            s.Recovered();
        });

        Assert.Equal(CheckOutcome.Ok, record.Outcome);
        Assert.Single(record.Errors);
    }

    [Fact]
    public void Missing_rights_are_explained_in_plain_words() =>
        Assert.Equal("Windows shows this only to an administrator.",
            Run("security.tasks", _ => NullLocalGuardLogger.Instance.Warn("X", "no", new UnauthorizedAccessException("Access is denied."))).Reason);

    [Fact]
    public async Task Stopping_the_scan_stops_it_but_a_time_out_in_one_check_does_not()
    {
        using var stop = new CancellationTokenSource();
        using (RunContext.Begin("run", NullLocalGuardLogger.Instance, _ledger, stop.Token))
        {
            await Checks.RunAsync("updates.summary", _ => throw new TaskCanceledException("timed out"));
            Assert.Equal(CheckOutcome.CouldNotCheck, Get("updates.summary").Outcome);

            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Checks.RunAsync("updates.summary", _ => throw new OperationCanceledException()));
        }
    }

    [Fact]
    public void Security_results_and_findings_decide_the_outcome()
    {
        Run("security.uac", _ => { });
        Run("security.tpm", _ => { });
        _ledger.ApplyResults([new SecurityCheckResult { Id = "uac", Status = HealthStatus.Critical }, new SecurityCheckResult { Id = "tpm", Status = HealthStatus.Unknown, PlainSummary = "Needs an administrator." }]);
        _ledger.ApplyFindings([new DiagnosticFinding { RuleId = "security.uac", Severity = FindingSeverity.Critical }]);

        Assert.Equal(CheckOutcome.Problem, Get("security.uac").Outcome);
        Assert.Equal(1, Get("security.uac").Problems);
        Assert.Equal(CheckOutcome.CouldNotCheck, Get("security.tpm").Outcome);
        Assert.Equal("Needs an administrator.", Get("security.tpm").Reason);
    }

    [Fact]
    public void Coverage_counts_only_what_should_have_been_answered()
    {
        var coverage = new ScanCoverage
        {
            Checks =
            [
                new() { Outcome = CheckOutcome.Ok }, new() { Outcome = CheckOutcome.Problem }, new() { Outcome = CheckOutcome.Partial, Id = "hardware.battery", Title = "Battery", Reason = "No answer." },
                new() { Outcome = CheckOutcome.NotApplicable }, new() { Outcome = CheckOutcome.Skipped }
            ]
        };

        Assert.Equal((2, 3), (coverage.Answered, coverage.Expected));
        Assert.False(coverage.IsComplete);
        Assert.Contains("2 of 3", coverage.Headline, StringComparison.Ordinal);
        Assert.Equal("Battery: No answer.", coverage.WhyUnknown("HardwareInfo.Battery"));
        Assert.Null(coverage.WhyUnknown("HardwareInfo.Drivers"));
    }

    [Fact]
    public void Contacted_hosts_are_added_up()
    {
        _ledger.NoteContact("example.org", "Updates", failed: false);
        _ledger.NoteContact("example.org", "Updates", failed: true);

        var contact = Assert.Single(_ledger.ToCoverage().NetworkContacts);
        Assert.Equal((2, 1), (contact.Requests, contact.Failed));
    }
}
