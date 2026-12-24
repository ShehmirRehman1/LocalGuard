using LocalGuard.Core.Updates;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Advisories.Feed;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Bugs found by reading all of LocalGuard.Core: each of these once gave a wrong or unproven answer.</summary>
public sealed class CoreTruthTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("localguard-core-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Theory]
    [InlineData("Windows 11 Pro", "24H2", "26100.9999", OsLifecycleStatus.EndOfLife)]
    [InlineData("Windows 11 Pro Education", "24H2", "26100.9999", OsLifecycleStatus.EndOfLife)]
    [InlineData("Windows 11 Enterprise", "24H2", "26100.9999", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Education", "24H2", "26100.9999", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Enterprise LTSC 2024", "24H2", "26100.9999", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Pro", "", "26300.10", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Pro", "", "29999.1", OsLifecycleStatus.Unknown)]
    [InlineData("Windows Server 2022 Datacenter", "21H2", "20348.1", OsLifecycleStatus.Unknown)]
    public void End_of_support_depends_on_the_edition(string edition, string version, string build, OsLifecycleStatus expected)
    {
        var os = new OsInfo { Platform = "Windows", Edition = edition, Version = version, Build = build };
        OsLifecycleEvaluator.Evaluate(os, new DateOnly(2026, 12, 23));
        Assert.Equal(expected, os.LifecycleStatus);
    }

    [Fact]
    public void A_check_with_a_gap_is_not_made_whole_by_one_good_answer()
    {
        var ledger = new ScanLedger(CheckPlatforms.Windows);
        using (RunContext.Begin("run", NullLocalGuardLogger.Instance, ledger, TestContext.Current.CancellationToken)) Checks.Run("security.uac", check => check.Partly("One part gave no answer."));
        ledger.ApplyResults(
        [
            new() { Id = "uac", Status = HealthStatus.Healthy },
            new() { Id = "defender.pua", Status = HealthStatus.Unknown, PlainSummary = "Not readable." },
            new() { Id = "defender.tamper", Status = HealthStatus.Healthy }
        ]);

        Assert.Equal(CheckOutcome.Partial, Get("security.uac").Outcome);
        Assert.Equal((CheckOutcome.Partial, "Not readable."), (Get("security.antivirus-hardening").Outcome, Get("security.antivirus-hardening").Reason));

        CheckRecord Get(string id) => ledger.ToCoverage().Checks.Single(c => c.Id == id);
    }

    [Fact]
    public void A_problem_whose_number_changed_is_not_called_gone()
    {
        var fewer = SnapshotDiffService.Compare(Scan("6 updates"), Scan("5 updates"));
        Assert.Empty(fewer.ResolvedFindings);
        Assert.Empty(fewer.NewFindings);

        var more = SnapshotDiffService.Compare(Scan("5 updates"), Scan("6 updates"));
        Assert.Empty(more.ResolvedFindings);
        Assert.Single(more.NewFindings);

        static DeviceScanSnapshot Scan(string title) => new() { Findings = [new() { RuleId = "updates.pending", Title = title }] };
    }

    [Fact]
    public void Separate_copies_of_an_app_are_all_updated()
    {
        InstalledApplication[] apps =
        [
            new() { Name = "Claude Code", PackageId = "Anthropic.ClaudeCode", Source = "WinGet", Version = "2.0.0", CanonicalId = "claude-code" },
            new() { Name = "@anthropic-ai/claude-code", PackageId = "@anthropic-ai/claude-code", Source = "npm", Version = "1.0.0", CanonicalId = "claude-code" }
        ];
        var scan = new DeviceScanSnapshot
        {
            SoftwareInventory = new() { Applications = [.. apps], Overlaps = Core.Identity.SoftwareIdentityResolver.DetectOverlaps(apps) },
            Updates = new() { OnlineChecksPerformed = true, PendingUpdates = [new() { Id = "@anthropic-ai/claude-code", Name = "@anthropic-ai/claude-code", Source = "npm", CurrentVersion = "1.0.0", AvailableVersion = "2.0.0" }] }
        };
        Assert.Equal(PlanItemDisposition.WillUpdate, Assert.Single(UpdatePlanner.BuildPlan(scan, new UpdateChoices()).Items).Disposition);
    }

    [Fact]
    public void Browsers_count_as_security_updates()
    {
        var scan = new DeviceScanSnapshot { Updates = new() { PendingUpdates = [new() { Id = "Brave.Brave", Name = "Brave", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "1.1" }] } };
        Assert.Equal(PlanItemDisposition.WillUpdate, Assert.Single(UpdatePlanner.BuildPlan(scan, new UpdateChoices(UpdateScope.SecurityOnly)).Items).Disposition);
    }

    [Fact]
    public void Versions_that_differ_only_in_a_letter_are_not_called_up_to_date()
    {
        Assert.Equal(UncoveredReason.VersionUnreadable, UncoveredApps.Judge("1.1.1k", "Example", "Example.Tool", "1.1.1w"));
        Assert.Equal(UncoveredReason.UpToDate, UncoveredApps.Judge("1.1.1w", "Example", "Example.Tool", "1.1.1w"));
        Assert.Equal(UncoveredReason.UpToDate, UncoveredApps.Judge("1.2.0", "Example", "Example.Tool", "1.2"));
    }

    [Fact]
    public void Antivirus_that_skips_a_whole_user_folder_is_a_problem()
    {
        Assert.Equal(HealthStatus.AttentionRequired, AntivirusExclusions.Check([@"C:\Users\person"], [], []).Status);
        Assert.Equal(HealthStatus.Healthy, AntivirusExclusions.Check([@"C:\Users\person\source\project"], [], []).Status);
    }

    [Fact]
    public void Administrator_answers_that_are_missing_stay_unknown()
    {
        var scan = new DeviceScanSnapshot();
        Assert.True(PrivilegedProbeApplier.TryApplyJson(scan, """{"Tpm":{"IsEnabled":true},"ExploitProtection":{"DepEnabled":true}}"""));
        Assert.Null(scan.HardwareInfo.PrivilegedProbeTimestampUtc);
        Assert.Null(scan.SecurityPosture.ExploitProtectionEnabled);
        Assert.Equal(HealthStatus.Unknown, Assert.Single(scan.SecurityPosture.Checks).Status);

        Assert.True(PrivilegedProbeApplier.TryApplyJson(scan, """{"ExploitProtection":{"DepEnabled":true,"CfgEnabled":false}}"""));
        Assert.False(scan.SecurityPosture.ExploitProtectionEnabled);
    }

    [Fact]
    public void An_old_administrator_answer_never_replaces_what_this_scan_read()
    {
        var scan = new DeviceScanSnapshot
        {
            SecurityPosture = new SecurityPosture
            {
                ExploitProtectionEnabled = false, ExploitProtectionSummary = "Read now",
                Checks = [new SecurityCheckResult { Id = "tpm", Status = HealthStatus.AttentionRequired, PlainSummary = "Read now" }]
            }
        };
        Assert.True(PrivilegedProbeApplier.TryApplyJson(scan, """
            {"CapturedUtc":"2026-01-02T00:00:00Z","Tpm":{"IsEnabled":true,"IsActivated":true},"ExploitProtection":{"DepEnabled":true,"AslrBottomUp":true,"CfgEnabled":true,"SehopEnabled":true}}
            """));
        Assert.Equal((HealthStatus.AttentionRequired, "Read now"), (scan.SecurityPosture.Checks[0].Status, scan.SecurityPosture.Checks[0].PlainSummary));
        Assert.False(scan.SecurityPosture.ExploitProtectionEnabled);
        Assert.Equal("Read now", scan.SecurityPosture.ExploitProtectionSummary);
    }

    [Theory]
    [InlineData(500, 45, true)]
    [InlineData(120, 17, true)]
    [InlineData(4000, 350, false)] // 9 percent of a big drive is still a lot of room
    [InlineData(4000, 40, true)]
    [InlineData(500, 90, false)]
    public void A_drive_is_nearly_full_when_little_room_is_left(double size, double free, bool expected)
    {
        var scan = new DeviceScanSnapshot { HardwareInfo = new HardwareInfo { Disks = [new DiskHealthInfo { Name = "Volume E:", IsLogicalVolume = true, TotalSizeGb = size, FreeSpaceGb = free }] } };
        Assert.Equal(expected, DiagnosticRuleEngine.Evaluate(scan).Findings.Exists(f => f.RuleId.StartsWith("hardware.disk.low-space.", StringComparison.Ordinal)));
    }

    [Fact]
    public void A_saved_scan_stays_readable_whatever_its_values_are()
    {
        var db = new LocalGuardDb(Path.Combine(_folder, "test.db"));
        const string token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        db.SaveSnapshot(new() { Id = "one", Findings = [new() { RuleId = "x", Title = "Password: \"quoted\" and more", TechnicalDetails = token }] });
        var saved = Assert.Single(Assert.IsType<DeviceScanSnapshot>(db.GetLatestSnapshot()).Findings);
        Assert.DoesNotContain(token, saved.TechnicalDetails, StringComparison.Ordinal);
        Assert.EndsWith("and more", saved.Title, StringComparison.Ordinal);
    }

    [Fact]
    public void A_damaged_answer_about_packages_is_not_a_clean_one()
    {
        var service = new LocalAdvisoryService(_folder);
        File.WriteAllText(service.OsvCacheFilePath, "{ broken");
        var inventory = new SoftwareInventory { Applications = [new() { Name = "left-pad", PackageId = "left-pad", Source = "npm", Version = "1.0.0" }] };
        var ledger = new ScanLedger(CheckPlatforms.Windows);
        using (RunContext.Begin("run", NullLocalGuardLogger.Instance, ledger, TestContext.Current.CancellationToken)) service.ApplyTo(new(), inventory, new(), new());
        Assert.Equal(CheckOutcome.CouldNotCheck, ledger.ToCoverage().Checks.Single(c => c.Id == "security.holes.packages").Outcome);
    }

    [Fact]
    public async Task An_incomplete_answer_about_packages_is_refused()
    {
        var service = new LocalAdvisoryService(_folder);
        var inventory = new SoftwareInventory { Applications = [new() { Name = "left-pad", PackageId = "left-pad", Source = "npm", Version = "1.0.0" }] };
        using var handler = new FixedAnswer("""{"results":[]}""");
        using var client = new HttpClient(handler);
        Assert.False((await service.RefreshOsvAdvisoriesAsync(inventory, client, TestContext.Current.CancellationToken)).Succeeded);
        Assert.False(File.Exists(service.OsvCacheFilePath));
    }

    [Fact]
    public void A_missing_version_does_not_take_the_place_of_another_one()
    {
        var list = new WorkstationManifest
        {
            Packages =
            [
                new() { Source = "WinGet", Id = "Python.Python.3.11", Name = "Python 3.11", Version = "3.11.1", CanonicalId = "python" },
                new() { Source = "WinGet", Id = "Python.Python.3.12", Name = "Python 3.12", Version = "3.12.1", CanonicalId = "python" }
            ]
        };
        var here = new SoftwareInventory { Applications = [new() { Source = "WinGet", PackageId = "Python.Python.3.12", Name = "Python 3.12", Version = "3.12.1", CanonicalId = "python" }] };
        var report = WorkstationManifestService.Compare(list, here);
        Assert.Equal("Python.Python.3.11", Assert.Single(report.MissingPackages).Id);
        Assert.Empty(report.VersionDrifts);
    }

    [Fact]
    public void One_program_on_two_address_kinds_is_counted_once()
    {
        var scan = new DeviceScanSnapshot();
        for (var port = 1; port <= 10; port++)
        {
            foreach (var address in new[] { "0.0.0.0", "::" }) scan.SecurityPosture.NetworkListeners.Add(new() { Port = port, ProcessId = 5, LocalAddress = address, IsExposedExternally = true });
        }

        Assert.DoesNotContain(DeclarativeRuleCatalog.Evaluate(scan, Path.Combine(_folder, "none.json")), f => f.RuleId.StartsWith("decl.security", StringComparison.Ordinal));
    }

    [Fact]
    public void Write_errors_of_a_drive_are_shown_too() =>
        Assert.Contains("3 err", DeviceReportBuilder.FormatCompactDiskTelemetry(new() { TotalSizeGb = 100, ReadErrorsUncorrected = 1, WriteErrorsUncorrected = 2 }), StringComparison.Ordinal);

    [Fact]
    public void One_program_cannot_take_the_same_lock_twice()
    {
        var name = $"LocalGuard.Test.{Guid.NewGuid():N}";
        using (var first = LocalGuardProcessLocks.TryAcquire(name, TimeSpan.Zero))
        {
            Assert.NotNull(first);
            Assert.Null(LocalGuardProcessLocks.TryAcquire(name, TimeSpan.Zero));
        }

        using var again = LocalGuardProcessLocks.TryAcquire(name, TimeSpan.Zero);
        Assert.NotNull(again);
    }

    private sealed class FixedAnswer(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(json), RequestMessage = request });
    }

    [Theory]
    [InlineData("WinGet", "3.4.1-1", false)] // RubyInstaller numbers its packages this way
    [InlineData("Scoop", "7.1.2-3", false)]
    [InlineData("WinGet", "3.4.1-rc1", true)]
    [InlineData("npm", "3.4.1-1", true)]
    public void A_package_number_after_the_version_is_no_unfinished_version(string source, string version, bool isPreview) =>
        Assert.Equal(isPreview, VersionStabilityFilter.IsPreReleaseVersion(version, source));

    [Theory]
    [InlineData("3.4.1-2", "3.4.1-1", 1)]
    [InlineData("3.4.1-1", "3.4.1", 1)]
    [InlineData("2026-10-02", "2026-09-30", 1)]
    [InlineData("2.5.0-rc1", "2.5.0", -1)]
    public void Numbers_after_a_dash_count(string left, string right, int expected)
    {
        Assert.True(LooseVersion.TryCompare(left, right, out var order));
        Assert.Equal(expected, Math.Sign(order));
    }

    [Theory]
    [InlineData(1603, "The app's installer ended with an error.")]
    [InlineData(1625, "A rule of your organization does not allow it.")]
    [InlineData(1633, "There is no version of it for this PC.")]
    [InlineData(1638, "Another version of this app is already installed.")]
    public void The_usual_errors_of_Windows_Installer_are_explained(int code, string start) =>
        Assert.StartsWith(start, InstallerExitCodes.Explain(code), StringComparison.Ordinal);

    [Fact]
    public void The_plan_names_sources_like_the_rest_of_the_app()
    {
        var scan = new DeviceScanSnapshot();
        scan.Updates.PendingUpdates.Add(new PendingUpdateItem { Id = "KB1", Name = "Example", Source = "WindowsUpdate", CurrentVersion = "1", AvailableVersion = "2" });
        var plan = UpdatePlanner.BuildPlan(scan, new UpdateChoices(), leftOutSources: ["WindowsUpdate"]);
        Assert.Equal("You turned off updates from Windows Update.", plan.Items[0].Reason);
        plan = UpdatePlanner.BuildPlan(scan, new UpdateChoices(), onlySources: ["npm"]);
        Assert.Equal("Windows Update is not part of this run.", plan.Items[0].Reason);
    }

    [Fact]
    public void A_waiting_driver_costs_no_points()
    {
        var scan = new DeviceScanSnapshot();
        var before = DeviceReportBuilder.ComputeHealthScore(scan);
        scan.Updates.PendingUpdates.Add(new PendingUpdateItem { Id = "1", Name = "Example driver", Source = "WindowsDriver" });
        Assert.Equal(before, DeviceReportBuilder.ComputeHealthScore(scan));
    }

    [Fact]
    public void A_pdf_breaks_lines_between_words_and_knows_letters_with_accents()
    {
        var scan = new DeviceScanSnapshot();
        var words = string.Join(' ', Enumerable.Repeat("fenêtre", 40));
        scan.Findings.Add(new DiagnosticFinding { RuleId = "example", Title = words, Severity = FindingSeverity.Medium });
        var pdf = System.Text.Encoding.Latin1.GetString(ReportExporter.ExportPdfBytes(ReportData.Create(scan, [])));
        Assert.Contains("/Encoding /WinAnsiEncoding", pdf, StringComparison.Ordinal);
        var lines = pdf.Split('\n').Where(l => l.Contains("fen", StringComparison.Ordinal)).ToList();
        Assert.True(lines.Count > 2);
        Assert.All(lines, l => Assert.Matches(@"(fenêtre\.?|\]) ?\) Tj\r?$", l));
    }

    [Theory]
    [InlineData(OsLifecycleStatus.Supported, "gets security updates")]
    [InlineData(OsLifecycleStatus.ApproachingEol, "gets security updates only for a short time")]
    [InlineData(OsLifecycleStatus.EndOfLife, "gets no more security updates")]
    [InlineData(OsLifecycleStatus.Unknown, "unknown whether it gets security updates")]
    public void Reports_say_in_words_whether_Windows_gets_updates(OsLifecycleStatus status, string words)
    {
        var scan = new DeviceScanSnapshot { OsInfo = new OsInfo { Edition = "Windows", LifecycleStatus = status } };
        scan.Updates.PendingUpdates.Add(new PendingUpdateItem { Id = "1", Name = "Example", Source = "WindowsUpdate", CurrentVersion = "1", AvailableVersion = "2" });
        var text = ReportExporter.ExportPlainText(ReportData.Create(scan, []));
        Assert.Contains($", {words}", text, StringComparison.Ordinal);
        Assert.Contains("[Windows Update] Example (1): 1 → 2", text, StringComparison.Ordinal);
    }
}
