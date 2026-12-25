using LocalGuard.App.Pages;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

public sealed class HomePagesTests
{
    private readonly List<string> _did = [];
    private readonly HomePages _home;

    public HomePagesTests() => _home = Make(_did);

    internal static HomePages Make(List<string> did)
    {
        Task Did(string what)
        {
            did.Add(what);
            return Task.CompletedTask;
        }

        return new HomePages(new HomeActions
        {
            Scan = () => Did("scan"), LookOnline = () => Did("online"), Stop = () => did.Add("stop"), FixCheck = c => Did($"fix {c.Id}"),
            Run = (action, _, _) => Did($"{action}"), Update = u => Did($"update {string.Join(",", u.Select(x => x.Id))}"), FixAll = p => Did($"all {p.Count}"), Restart = () => Did("restart"), OpenWindows = p => did.Add($"windows {p.Address}"), UpdateLocalGuard = () => Did("own"), ForgetWarning = () => did.Add("forget"), ShowsTechnicalDetails = () => true
        });
    }

    /// <summary>A PC with one of each: urgent, less urgent, a step by hand, a hint and something unknown.</summary>
    internal static DeviceScanSnapshot Troubled() => new()
    {
        SecurityPosture = new SecurityPosture
        {
            Checks =
            [
                new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", Status = HealthStatus.Critical, PlainSummary = "The firewall is off.", SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles },
                new SecurityCheckResult { Id = "uac", Title = "User Account Control", Status = HealthStatus.AttentionRequired, PlainSummary = "Programs are not stopped." }
            ]
        },
        Findings =
        [
            new DiagnosticFinding { RuleId = "diagnostics.path.missing", Severity = FindingSeverity.Medium, Category = "PATH", Title = "Missing folders", PlainSummary = "2 folders are gone.", Recommendation = "Remove them.", TechnicalDetails = "C:\\Old" },
            new DiagnosticFinding { RuleId = "maintenance.cache.big", Severity = FindingSeverity.Low, Category = "Cache", Title = "Caches are large", PlainSummary = "They hold 2 GB.", Recommendation = "Clean them." }
        ],
        Coverage = Checks(CheckOutcome.CouldNotCheck),
        TrendReport = new TrendReport { SnapshotsAnalyzed = 3, Summary = "Free space went down.", Indicators = [new TrendIndicator { Metric = "Free space", Direction = "Down", Before = "40 GB", Now = "28 GB", Status = HealthStatus.AttentionRequired }] }
    };

    private static DeviceScanSnapshot Fine(CheckOutcome last = CheckOutcome.Ok) => new() { Updates = new UpdateSummary { OnlineChecksPerformed = true }, Coverage = Checks(last) };

    private static ScanCoverage Checks(CheckOutcome last) => new()
    {
        Checks =
        [
            new CheckRecord { Id = "security.firewall", Title = "Firewall", Outcome = CheckOutcome.Ok },
            new CheckRecord { Id = "security.tpm", Title = "Security chip", Outcome = last, Reason = last == CheckOutcome.Ok ? string.Empty : "Windows shows it only to administrators.", HowToFix = last == CheckOutcome.Ok ? string.Empty : ScanCheckCatalog.AdminHint }
        ]
    };

    private Page Home => _home.Build("home")!;

    [Fact]
    public void BeforeTheFirstScan_NothingIsClaimed()
    {
        Assert.Equal(("Not checked yet", "–", Tone.Quiet), (Home.Title, Home.Score!.Text, Home.Score.Tone));
        Assert.Equal(ButtonNames.ScanPc, Assert.Single(Home.Buttons).Text);
        Assert.Empty(Home.Groups);
    }

    [Fact]
    public void Problems_AreThoseOfTheReport_MostUrgentFirst()
    {
        _home.Show(Troubled(), null);
        var report = TodoList.Build(Troubled(), null);

        Assert.Equal(["Fix now", "Can wait", "Not known yet"], Home.Groups.Select(g => g.Heading));
        Assert.Equal(report.Items.Select(i => i.Title), Home.Groups.SelectMany(g => g.Visible).Select(r => r.Title));
        Assert.Equal($"{report.ToFix} problems", Home.Title);
        Assert.Equal(Tone.Bad, Home.Score!.Tone);
        Assert.True(Home.IsSplit);
    }

    [Fact]
    public void OtherParts_ShowTheirProblems_AsHomeDoes()
    {
        var scan = Troubled();
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = "Papyrus", PackageId = "papyrus", Confidence = AdvisoryConfidence.High, Severity = FindingSeverity.Critical, Summary = "A vulnerability.", ExploitedCveIds = ["CVE-2026-1"] }];
        _home.Show(scan, null);

        var security = _home.ProblemsOf(ScreenNames.Security);
        Assert.Equal([("Fix now", Tone.Bad), ("Can wait", Tone.Later)], security.Select(g => (g.Heading, g.Sign)));
        Assert.Equal(["Papyrus has a known vulnerability", "Turn on Windows Firewall"], security[0].Visible.Select(r => r.Title)); // the update is on another page, but a hole belongs here too
        Assert.Equal("Turn On", security[0].Visible.Last().Button?.Text);
        Assert.DoesNotContain(_home.ProblemsOf(ScreenNames.Updates).SelectMany(g => g.Visible), r => r.Title.Contains("Firewall", StringComparison.Ordinal));
    }

    [Fact]
    public async Task OnlyAnUrgentRow_HasItsButton_AndItFixesThatOne()
    {
        _home.Show(Troubled(), null);
        var withButton = Home.Groups.SelectMany(g => g.Visible).Where(r => r.HasButton).ToList();
        Assert.Equal("Turn On", Assert.Single(withButton).Button!.Text);
        await withButton[0].Button!.Command.ExecuteAsync(null);
        Assert.Equal(["fix firewall"], _did);
    }

    [Fact]
    public void AllGood_IsSaidOnlyWhenEverythingIsKnown()
    {
        _home.Show(Fine(), null);
        Assert.Equal(("All good", 100), (Home.Title, Home.Score!.Points));

        _home.Show(Fine(CheckOutcome.CouldNotCheck), null);
        Assert.Equal(("No problems found", 99), (Home.Title, Home.Score!.Points));
        Assert.Contains(Home.Groups.SelectMany(g => g.Visible), r => r.Title == "1 thing is unknown");
        Assert.True(Home.IsCalm);
    }

    [Fact]
    public void EveryPageThatHomeLinksTo_IsThere_AndSaysWhatToDo()
    {
        var pages = Crawl(_home, Troubled());
        Assert.True(pages.Count >= 7, string.Join(", ", pages.Keys));
        Assert.All(pages.Where(p => p.Value.IsOne), p => Assert.True(p.Value.HasLead && (p.Value.HasButtons || p.Value.Groups.Count > 0), p.Key));
    }

    [Fact]
    public void AProblemLocalGuardCannotSolve_ShowsTheSteps_AndThePlace()
    {
        _home.Show(Troubled(), null);
        var byHand = _home.Build("home/security.uac")!;
        Assert.Equal(ButtonNames.OpenInWindows, Assert.Single(byHand.Buttons).Text);
        Assert.Equal(["1", "2"], byHand.Groups[0].Visible.Cast<TextRow>().Select(r => r.Number));

        string? opened = null;
        _home.Opened = path => opened = path;
        var inTheApp = _home.Build("home/diagnostics.path.missing")!;
        Assert.Single(inTheApp.Buttons)!.Command.Execute(null);
        Assert.Equal("pc/path", opened);
    }

    [Fact]
    public void AdviceForAPlace_LeavesOutTheWay_BecauseEverythingIsHere()
    {
        _home.Show(new DeviceScanSnapshot { Findings = [new DiagnosticFinding { RuleId = "security.startup.unusual", Severity = FindingSeverity.Low, Title = "x", PlainSummary = "x", Recommendation = $"Open {AppGuide.PlaceOf(ScreenNames.Security, TabNames.StartsWithWindows)} and check that you know each one." }] }, null);
        Assert.Equal("Check that you know each one.", _home.Build("home/hint/security.startup.unusual")!.Groups[0].Visible.First().Title);
    }

    [Fact]
    public async Task WhatIsUnknown_CanBeAllowedOrLookedUp()
    {
        _home.Show(Troubled(), null);
        await _home.Build("home/coverage.gaps")!.Buttons[0].Command.ExecuteAsync(null);
        await _home.Build("home/updates.unknown")!.Buttons[0].Command.ExecuteAsync(null);
        Assert.Equal(["CollectPrivilegedHardwareProbe", "online"], _did);
    }

    [Fact]
    public void AProblemThatIsGone_SaysSo_InsteadOfFailing()
    {
        _home.Show(Troubled(), null);
        _home.Show(Fine(), null);
        Assert.Equal("This is solved", _home.Build("home/security.firewall")!.Title);
        Assert.Equal("This is solved", _home.Build("home/hint/gone")!.Title);
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)] // no button that does nothing
    public void AScan_ShowsEveryStep_AndStopOnlyIfItWorks(bool canStop, int buttons)
    {
        _home.ShowWork(new RunningWork("Scanning…", canStop, new ScanProgress(
        [
            new ScanStep("a", "A", "Security", false, true, CheckOutcome.Ok, null), new ScanStep("b", "B", "Security", true, false, CheckOutcome.NotRun, null),
            new ScanStep("c", "C", "Network", false, true, CheckOutcome.Ok, null), new ScanStep("d", "D", "Storage", false, false, CheckOutcome.NotRun, null),
            new ScanStep("updates.manager.a", "Updates from WinGet", "Updates", false, true, CheckOutcome.Ok, 3), new ScanStep("updates.manager.b", "Updates from npm", "Updates", true, false, CheckOutcome.NotRun, null),
            new ScanStep("updates.manager.c", "Updates from pip", "Updates", false, true, CheckOutcome.CouldNotCheck, null), new ScanStep("updates.manager.d", "Updates from Scoop", "Updates", false, true, CheckOutcome.NotApplicable, null)
        ])));
        Assert.Equal((buttons, "62%", true), (Home.Buttons.Count, Home.Score!.Text, Home.Buttons.All(b => b.IsReady)));
        Assert.Equal([("Security", "1 of 2", ""), ("Network", "", "1 check"), ("Storage", "", ""), ("Updates", "3 of 4", "")], Home.Groups[0].Visible.Select(r => (r.Title, r.Busy, r.Value)));
        Assert.Equal([("WinGet", "", "3 updates"), ("npm", "Asking", ""), ("pip", "", "No answer")], Home.Groups[1].Visible.Select(r => (r.Title, r.Busy, r.Value)));
    }

    [Fact]
    public void WhileSomethingElseRuns_HomeStaysAsItIs_AndItsButtonsWait()
    {
        _home.Show(Troubled(), null);
        var before = Home;
        _home.ShowWork(new RunningWork("Updating Acme…", true));
        Assert.Equal((before.Title, before.Lead, before.Groups.Count), (Home.Title, Home.Lead, Home.Groups.Count));
        Assert.All(Home.Buttons, b => Assert.False(b.Command.CanExecute(null)));
    }

    [Fact]
    public void NewsAboutLocalGuardItself_IsOnHome_WithoutMakingItAProblem()
    {
        _home.Show(Fine(), null);
        _home.OwnUpdate = "Version 9 is ready.";
        _home.StorageWarning = "The file was damaged and deleted.";
        Assert.Equal(["A newer LocalGuard is ready", "Saved scans were lost"], Home.Groups.Single(g => g.Heading == "LocalGuard").Visible.Select(r => r.Title));
        Assert.True(Home.IsCalm);
        _home.Build("home/warning")!.Buttons[0].Command.Execute(null);
        Assert.Equal(["forget"], _did);
    }

    [Fact]
    public void AChange_IsToldOnce_AndTheSameValueIsNone()
    {
        var told = 0;
        _home.Changed += (_, _) => told++;
        _home.CheckedText = "Checked just now";
        _home.CheckedText = "Checked just now";
        Assert.Equal(1, told);
    }

    /// <summary>Follows every row, as a person could.</summary>
    internal static Dictionary<string, Page> Crawl(HomePages home, DeviceScanSnapshot scan)
    {
        home.Show(scan, null);
        home.OwnUpdate = "Version 9 is ready.";
        home.StorageWarning = "The file was damaged and deleted.";
        return PageCrawler.Crawl(home, "home");
    }
}
