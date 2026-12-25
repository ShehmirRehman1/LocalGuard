using LocalGuard.Core.Storage;
using LocalGuard.Core.Logging;
using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Activity.</summary>
public sealed class ActivityPagesTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static CheckRecord Check(string title, string area, CheckOutcome outcome, string reason = "", string fix = "") =>
        new() { Id = $"test.{title.ToLowerInvariant()}", Title = title, Area = area, Outcome = outcome, Reason = reason, HowToFix = fix, DurationMs = 1200 };

    private static InstalledApplication App(string name, string version) => new() { Name = name, Version = version, Source = "WinGet", PackageId = $"Example.{name}" };

    /// <summary>Two scans, a few records and some lines in the log.</summary>
    internal static void Fill(PageStage stage)
    {
        stage.Db.AppendRollbackRecord(new PackageRollbackRecord { Source = "WinGet", PackageId = "papyrus", PackageName = "Papyrus", PreviousVersion = "1.0", NewVersion = "2.0" });
        stage.Updates.UpdateFromSnapshot(new DeviceScanSnapshot());
        Fill(stage.Db, stage.Logger, stage.Activity, stage.Reports);
    }

    internal static void Fill(AppTestEnv env) => Fill(env.Db, env.Logger, env.Main.Activity, env.Main.Reports);

    private static void Fill(LocalGuardDb db, ILocalGuardLogger logger, ActivityViewModel activity, ReportsViewModel reports)
    {
        var old = new DeviceScanSnapshot { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-3), Findings = [new DiagnosticFinding { RuleId = "example.old", Severity = FindingSeverity.High, Title = "Papyrus did not start any more" }] };
        old.SoftwareInventory.Applications = [App("Calendar", "12.3"), App("Old tool", "1.0")];
        var scan = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow, DurationMs = 61_500, Findings = [new DiagnosticFinding { RuleId = "example.new", Severity = FindingSeverity.Critical, Title = "Windows Firewall is off" }],
            Coverage = new ScanCoverage
            {
                Checks =
                [
                    Check("Firewall", "Security", CheckOutcome.Problem, "It is off."), Check("Antivirus", "Security", CheckOutcome.Ok, "It is on."), Check("Security chip", "Security", CheckOutcome.CouldNotCheck, "Windows shows this only to an administrator.", ScanCheckCatalog.AdminHint),
                    Check("Drives", "This PC", CheckOutcome.Ok), Check("Updates from npm", "Updates", CheckOutcome.Skipped, "This scan did not look online."), Check("Updates from pip", "Updates", CheckOutcome.Skipped, "This scan did not look online."), Check("Battery", "This PC", CheckOutcome.NotApplicable, "This PC has no battery.")
                ],
                NetworkContacts = [new NetworkContact { Host = "api.example.com", Purpose = "Known vulnerabilities", Requests = 2 }]
            }
        };
        scan.Coverage.Checks[2].Errors = ["Access denied (5)"];
        scan.Coverage.Checks[1].Limit = "It does not see other accounts.";
        scan.Coverage.Checks[1].Items = 3;
        scan.SoftwareInventory.Applications = [App("Calendar", "12.4"), App("New tool", "2.0")];
        db.SaveSnapshot(old);
        db.SaveSnapshot(scan);
        db.AppendAudit(new AuditRecord { TimestampUtc = DateTimeOffset.UtcNow.AddDays(-20), Source = "Uninstall", Action = "SetAsideLeftover", Target = @"C:\Users\Example\AppData\Local\Example Company\Old tool", Reason = "Left behind by Old tool", Result = "Succeeded", VerificationStatus = "Verified", Details = "Moved aside" });
        db.AppendAudit(new AuditRecord { Source = "Scanner", Action = "DeviceScanOnline", Target = "This PC", Result = "2 apps, 1 problem", VerificationStatus = "Partial" });
        db.AppendAudit(new AuditRecord { Source = "BrokerClient", Action = nameof(BrokerActionId.CreateRestorePoint), Target = "LocalDevice", Reason = "Before an update", PrivilegeLevel = "ElevatedOnDemand", Result = "Failed (5)", VerificationStatus = "Failed", Details = "Windows said no." });
        db.AppendAudit(new AuditRecord { Source = "MaintenanceExecution", Action = "Upgrade_winget", Target = "Example.Calendar", Result = "Succeeded", VerificationStatus = "Verified" });
        logger.Info("Scan", "The scan started");
        logger.Warn("Scan", "The security chip was not read");
        activity.Show(scan, SnapshotDiffService.Compare(old, scan));
        reports.Show(scan, null);
    }

    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = new PageStage();
        List<Page> pages = [.. PageCrawler.Crawl(stage.ActivityPages, "activity").Values];
        Fill(stage);
        await stage.Log.ReadAsync();
        pages.AddRange(PageCrawler.Crawl(stage.ActivityPages, "activity").Values);
        await Press(stage, "activity/did", ButtonNames.ShowAll);
        await Press(stage, "activity/log", ButtonNames.OnlyProblems);
        pages.AddRange(PageCrawler.Crawl(stage.ActivityPages, "activity").Values);
        return pages;
    }).GetAwaiter().GetResult();

    private static Task Press(PageStage stage, string path, string button) => stage.At(path).Button(button)!.Command.ExecuteAsync(null);

    [Fact]
    public async Task EveryPageThatActivityLinksTo_IsThere()
    {
        Fill(_stage);
        await _stage.Log.ReadAsync();
        var pages = PageCrawler.Crawl(_stage.ActivityPages, "activity");
        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Activity).Tabs, tab => Assert.Contains($"activity/{tab.Key}", pages.Keys));
        Assert.All(pages.Values, p => Assert.NotEmpty(p.Groups));
        Assert.Contains(pages.Keys, k => k.StartsWith("activity/did/", StringComparison.Ordinal));
        Assert.Contains(pages.Keys, k => k.StartsWith("activity/log/", StringComparison.Ordinal));
        Assert.Contains(pages.Keys, k => k.StartsWith("activity/scan/", StringComparison.Ordinal));
    }

    [Fact]
    public void WhatChanged_IsOnTop_WithProblemsByName()
    {
        Fill(_stage);
        var hub = _stage.At("activity");
        Assert.Equal("New", hub.Row("Windows Firewall is off")!.Value);
        Assert.Equal((Tone.Good, "Solved"), (hub.Row("Papyrus did not start any more")!.Tone, hub.Row("Papyrus did not start any more")!.Value));
        Assert.Equal("1", hub.Row("Apps updated")!.Value);

        var changes = _stage.At("activity/changes");
        Assert.Equal("12.3 → 12.4", changes.Row("Calendar")!.Value);
        Assert.Equal("2.0 · WinGet", changes.Row("New tool")!.Value);
        Assert.NotNull(changes.Row("Old tool"));
    }

    [Fact]
    public void AnEarlierScan_IsComparedWithNow()
    {
        Fill(_stage);
        var scans = _stage.At("activity/scans").Groups[0].Visible.ToList();
        Assert.Null(scans[0].Path); // the newest one has nothing to be compared with
        var page = _stage.At(scans[1].Path!);
        Assert.Equal("1 → 1", page.Row("Problems")!.Value);
        Assert.Equal("12.3 → 12.4", page.Row("Calendar")!.Value);
        Assert.Equal("This scan is no longer there", _stage.At("activity/scan/gone").Title);
    }

    [Fact]
    public async Task WhatLocalGuardDid_IsSaidInPlainWords_AndScansOnlyWhenAsked()
    {
        Fill(_stage);
        var page = _stage.At("activity/did");
        Assert.Equal(2, page.Groups.Count);
        Assert.Equal((Tone.Wait, "Did not work"), (page.Row("Made a restore point")!.Tone, page.Row("Made a restore point")!.Value));
        Assert.NotNull(page.Row("Updated with WinGet"));
        Assert.Null(page.Row("Scanned the PC and looked online"));

        await Press(_stage, "activity/did", ButtonNames.ShowAll);
        Assert.NotNull(_stage.At("activity/did").Row("Scanned the PC and looked online"));
        await Press(_stage, "activity/did", ButtonNames.OnlyChanges);

        _stage.At("activity/did").Search!.Text = "scanned";
        Assert.Equal("Scanned the PC and looked online", Assert.Single(_stage.At("activity/did").Groups.SelectMany(g => g.Visible)).Title);
        _stage.At("activity/did").Search!.Text = "qqq";
        Assert.Equal("Nothing matches.", _stage.At("activity/did").Groups[0].Visible.Single().Title);
    }

    [Fact]
    public void OneAction_ShowsReasonPermissionAndWhatItSaid()
    {
        Fill(_stage);
        var page = _stage.At(_stage.At("activity/did").Row("Made a restore point")!.Path!);
        Assert.Equal("Did not work", page.Lead);
        Assert.Equal("As administrator", page.Row("Permission")!.Value);
        Assert.NotNull(page.Row("Before an update"));
        Assert.NotNull(page.Row("Windows said no."));
        Assert.Equal("CreateRestorePoint", page.Row("Name in the records")!.Value);
        _stage.ShowsTechnicalDetails = false;
        Assert.Null(_stage.At(_stage.At("activity/did").Row("Made a restore point")!.Path!).Row("Name in the records"));
    }

    [Fact]
    public async Task OpenChecks_ComeFirst_AndCanBeAllowed()
    {
        Fill(_stage);
        var page = _stage.At("activity/checks");
        Assert.Equal(("3 of 4 checks done", "One needs your permission."), (page.Title, page.Lead));
        Assert.Equal(["Not fully checked", "Problems found", "Checked", "", "This scan"], page.Groups.Select(g => g.Heading));
        Assert.Equal("2 checks", page.Row("Security")!.Value);
        Assert.Equal("3", page.Row("Left out")!.Value);
        await page.Button(ButtonNames.ProbeFirmware)!.Command.ExecuteAsync(null);
        Assert.Contains("administrator", _stage.Did);

        var check = _stage.At("activity/check/test.security chip");
        Assert.NotNull(check.Row("Windows shows this only to an administrator."));
        Assert.Null(check.Row(ScanCheckCatalog.AdminHint)); // the button says it
        Assert.NotNull(check.Row("Access denied (5)"));
        Assert.NotNull(check.Button(ButtonNames.ProbeFirmware));
        Assert.NotNull(_stage.At("activity/check/test.antivirus").Row("It does not see other accounts."));
        Assert.Equal("3", _stage.At("activity/check/test.antivirus").Row("Things read")!.Value);
    }

    [Fact]
    public void Checks_AreFoundByTheirResult_AndOnesLeftOutForOneReasonStandTogether()
    {
        Fill(_stage);
        _stage.At("activity/checks").Search!.Text = "skipped npm";
        Assert.Equal("Updates from npm", Assert.Single(_stage.At("activity/checks").Groups[0].Visible).Title);

        var left = _stage.At("activity/left-out");
        var reasons = Assert.Single(left.Groups).All.Select(r => r.Note).ToList();
        Assert.Equal(3, reasons.Count);
        Assert.Equal(reasons.Order(StringComparer.Ordinal), reasons);
        Assert.Contains("api.example.com", _stage.At("activity/servers").Groups[0].Visible.First().Title, StringComparison.Ordinal);
        Assert.Equal(ScanCheckCatalog.NeverChecked.Count, _stage.At("activity/never").Groups[0].Visible.Count());
    }

    [Fact]
    public async Task EveryReport_IsSaved_Opened_AndWrittenDown()
    {
        Assert.Equal(string.Empty, _stage.At("activity/reports").Lead);
        Fill(_stage);
        foreach (var kind in Enum.GetValues<ReportKind>()) await _stage.Reports.SaveAsync(kind);

        var files = Directory.GetFiles(_stage.Reports.Folder).Select(Path.GetFileName).ToList();
        Assert.Equal(8, files.Count);
        Assert.All(new[] { ".html", ".pdf", ".txt", ".md", ".csv", ".json", ".zip" }, end => Assert.Contains(files, f => f!.EndsWith(end, StringComparison.Ordinal)));
        Assert.Contains(_stage.Did, d => d.StartsWith("open localguard-report", StringComparison.Ordinal) && d.EndsWith(".html", StringComparison.Ordinal));
        var group = _stage.At("activity/reports").Groups[0];
        group.Ask(int.MaxValue);
        Assert.All(group.Visible, r => Assert.Equal("Saved", r.Value));
        Assert.All(_stage.Db.GetRecentAuditEvents(8), a => Assert.True(ActionNames.IsKnown(a.Action), a.Action));
    }

    [Fact]
    public async Task CopyingAReport_SaysWhetherTheNameIsHidden()
    {
        Fill(_stage);
        await _stage.At("activity/reports").Button(ButtonNames.CopyReport)!.Command.ExecuteAsync(null);
        Assert.Contains("LocalGuard", _stage.Copied!, StringComparison.Ordinal);
        Assert.Contains(_stage.Did, d => d.Contains("are hidden", StringComparison.Ordinal));
        _stage.Settings.HidesPersonalDetails = false;
        await _stage.Reports.CopyAsync();
        Assert.Contains(_stage.Did, d => d.Contains("contains your name", StringComparison.Ordinal));
        Assert.Contains("contain your name", _stage.At("activity/reports").Groups[0].Footer, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheLog_ShowsTheNewestLineFirst_AndCanShowOnlyProblems()
    {
        Fill(_stage);
        Assert.Equal("Reading…", _stage.At("activity/log").Lead);
        await _stage.Log.ReadAsync();
        var page = _stage.At("activity/log");
        Assert.Equal("The security chip was not read", page.Groups[0].Visible.First().Title);
        Assert.Equal("1 warning in the newest 2 lines.", page.Lead);
        Assert.Equal("Warning", _stage.At(page.Groups[0].Visible.First().Path!).Title);

        await Press(_stage, "activity/log", ButtonNames.OnlyProblems);
        Assert.Single(_stage.At("activity/log").Groups[0].Visible);
        _stage.At("activity/log").Search!.Text = "started";
        Assert.Equal("No line matches.", _stage.At("activity/log").Groups[0].Visible.Single().Title);
        Assert.Equal("No errors", _stage.At("activity").Row(TabNames.Log)!.Value);
    }
}
