using System.Net;
using System.Text.Json.Nodes;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the reports say when something is unknown, left out or hidden.</summary>
public sealed class HonestReportTests
{
    private static CheckRecord Check(string id, CheckOutcome outcome, string reason = "") =>
        new() { Id = id, Title = ScanCheckCatalog.Find(id)!.Title, Area = ScanCheckCatalog.Find(id)!.Area, Outcome = outcome, Reason = reason };

    private static DeviceScanSnapshot Scan(params CheckRecord[] checks) => new()
    {
        MachineName = "EXAMPLE-PC", UserName = "samplename", OverallStatus = HealthStatus.Healthy,
        OsInfo = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", PendingReboot = false },
        Coverage = new ScanCoverage { Checks = [.. checks] }
    };

    private static string[] AllReadableReports(DeviceScanSnapshot scan)
    {
        var data = ReportData.Create(scan, []);
        return [ReportExporter.ExportPlainText(data), ReportExporter.ExportMarkdownSummary(data), WebUtility.HtmlDecode(ReportExporter.ExportHtml(data)), ReportExporter.ExportAiBriefJson(data), ReportExporter.ExportJson(data)];
    }

    [Fact]
    public void Every_report_names_what_could_not_be_checked_and_why()
    {
        var scan = Scan(Check("security.firewall", CheckOutcome.Ok), Check("security.tpm", CheckOutcome.CouldNotCheck, "Windows shows this only to an administrator."));

        Assert.All(AllReadableReports(scan), report =>
        {
            Assert.Contains("1 of 2 checks finished", report, StringComparison.Ordinal);
            Assert.Contains("Security chip (TPM)", report, StringComparison.Ordinal);
            Assert.Contains("only to an administrator", report, StringComparison.Ordinal);
            Assert.Contains("Files are not searched for malware", report, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void Healthy_is_only_said_without_limits_when_everything_was_checked()
    {
        var incomplete = Scan(Check("security.tpm", CheckOutcome.CouldNotCheck, "x"));
        var complete = Scan(Check("security.tpm", CheckOutcome.Ok));

        foreach (var report in new Func<ReportData, string>[] { ReportExporter.ExportJson, ReportExporter.ExportAiBriefJson })
        {
            Assert.DoesNotContain("Healthy. Nothing is urgent.", report(ReportData.Create(incomplete, [])), StringComparison.Ordinal);
            Assert.Contains("Nothing urgent in what could be checked.", report(ReportData.Create(incomplete, [])), StringComparison.Ordinal);
            Assert.Contains("Healthy. Nothing is urgent.", report(ReportData.Create(complete, [])), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Unknown_results_do_not_lower_the_score_and_the_basis_is_shown()
    {
        var scan = Scan(Check("security.tpm", CheckOutcome.CouldNotCheck, "x"), Check("security.firewall", CheckOutcome.Ok));
        var before = DeviceReportBuilder.ComputeHealthScore(scan);
        scan.SecurityPosture.Checks.Add(new SecurityCheckResult { Id = "tpm", Status = HealthStatus.Unknown });

        Assert.Equal(before, DeviceReportBuilder.ComputeHealthScore(scan));
        Assert.Contains("1 of 2 checks", DeviceReportBuilder.DescribeScoreBasis(scan), StringComparison.Ordinal);
    }

    [Fact]
    public void Updates_are_never_called_current_when_a_source_gave_no_answer()
    {
        var scan = Scan(Check("os.identity", CheckOutcome.Ok));
        scan.Updates = new UpdateSummary { OnlineChecksPerformed = true, FailedChecks = ["Windows Update"] };

        Assert.All(AllReadableReports(scan).Take(3), r => Assert.Contains("o answer from Windows Update", r, StringComparison.Ordinal));
        Assert.All(AllReadableReports(scan), r => Assert.DoesNotContain("up to date.", r, StringComparison.Ordinal));
    }

    [Fact]
    public void Short_reports_say_how_much_they_leave_out()
    {
        var scan = Scan(Check("os.identity", CheckOutcome.Ok));
        scan.Updates = new UpdateSummary
        {
            OnlineChecksPerformed = true,
            PendingUpdates = [.. Enumerable.Range(1, 75).Select(i => new PendingUpdateItem { Name = $"App {i}", Id = $"app.{i}", Source = "WinGet", CurrentVersion = "1", AvailableVersion = "2" })]
        };
        var data = ReportData.Create(scan, [], plan: UpdatePlanner.BuildPlan(scan, new UpdateChoices()));

        Assert.Contains("and 35 more. The full report lists all 75.", ReportExporter.ExportPlainText(data), StringComparison.Ordinal);
        Assert.Contains("… and 35 more.", ReportExporter.ExportAiBriefJson(data), StringComparison.Ordinal);
        Assert.Equal(75, JsonNode.Parse(ReportExporter.ExportAiBriefJson(data))!["updateDecisions"]!["readyCount"]!.GetValue<int>());
        Assert.Equal(75, JsonNode.Parse(ReportExporter.ExportJson(data))!["scan"]!["updates"]!["pendingUpdates"]!.AsArray().Count);
    }

    [Fact]
    public void Personal_details_are_hidden_everywhere_and_the_report_says_so()
    {
        var scan = Scan(Check("security.hosts", CheckOutcome.Ok));
        scan.SecurityPosture.CustomHostsEntries = ["192.168.7.20 nas.example"];
        scan.SecurityPosture.NetworkListeners = [new NetworkListenerEntry { LocalAddress = "fe80::1c2:3d4:5e6:7f8", Port = 1, ProcessName = "x" }];
        scan.Findings = [new DiagnosticFinding { Title = "Folder of samplename on EXAMPLE-PC", PlainSummary = "Version 10.0.26100.1 at 192.168.7.20, mail a.person@example.com, S-1-5-21-1-2-3-1001", Recommendation = "-" }];

        Assert.All(AllReadableReports(scan), report =>
        {
            foreach (var secret in new[] { "samplename", "EXAMPLE-PC", "192.168.7.20", "fe80::1c2", "a.person@example.com", "S-1-5-21-1-2-3" }) Assert.DoesNotContain(secret, report, StringComparison.OrdinalIgnoreCase);
        });
        Assert.Contains("10.0.26100.1", ReportExporter.ExportPlainText(ReportData.Create(scan, [])), StringComparison.Ordinal);
        Assert.Contains("network address", ReportData.Create(scan, []).Privacy.Describe(), StringComparison.Ordinal);
        Assert.Contains("switched off", ReportData.Create(scan, [], hidePersonalDetails: false).Privacy.Describe(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("user", "The user folder")]
    [InlineData("Admin", "Ask an admin")]
    public void Common_account_names_do_not_blank_out_ordinary_words(string name, string text) =>
        Assert.Equal(text, LocalGuard.Core.Security.PrivacyScrubber.Scrub(text, "PC", userName: name));

    [Fact]
    public void An_unreadable_app_list_does_not_look_like_removed_apps()
    {
        var before = Scan(Check("os.identity", CheckOutcome.Ok));
        before.SoftwareInventory.Applications = [new InstalledApplication { Name = "ripgrep", PackageId = "ripgrep", Source = "cargo", Version = "1" }, new InstalledApplication { Name = "Tool", PackageId = "tool", Source = "npm", Version = "1" }];
        var after = Scan(Check($"{ScanCheckCatalog.SoftwarePrefix}cargo", CheckOutcome.CouldNotCheck, "It took too long to answer."));

        var diff = SnapshotDiffService.Compare(before, after);

        Assert.Equal("Tool", Assert.Single(diff.RemovedApplications).Name);
        Assert.Contains(diff.NotComparable, n => n.Contains("cargo", StringComparison.Ordinal));
    }

    [Fact]
    public void A_problem_is_not_called_solved_when_its_check_failed_this_time()
    {
        var finding = new DiagnosticFinding { RuleId = "hardware.drivers.unsigned", Title = "Unsigned driver", Severity = FindingSeverity.Low };
        var before = Scan(Check("hardware.drivers", CheckOutcome.Problem));
        before.Findings = [finding];

        var failed = SnapshotDiffService.Compare(before, Scan(Check("hardware.drivers", CheckOutcome.CouldNotCheck, "x")));
        var gone = SnapshotDiffService.Compare(before, Scan(Check("hardware.drivers", CheckOutcome.Ok)));

        Assert.Empty(failed.ResolvedFindings);
        Assert.Contains(failed.NotComparable, n => n.Contains("Unsigned driver", StringComparison.Ordinal));
        Assert.Single(gone.ResolvedFindings);
    }

    [Fact]
    public void The_overview_shows_the_gaps_and_does_not_claim_everything_is_fine()
    {
        var page = new OverviewViewModel((_, _, _) => Task.CompletedTask);

        page.UpdateFromSnapshot(Scan(Check("security.tpm", CheckOutcome.CouldNotCheck, "x"), Check("security.firewall", CheckOutcome.Ok)));

        Assert.True(page.IsCoverageIncomplete);
        Assert.Single(page.CoverageGaps);
        Assert.Equal("No problem found in what was checked", page.HeroHeadlineText);
        Assert.Equal("No issues in what could be checked", page.AttentionEmptyTitle);
    }
}
