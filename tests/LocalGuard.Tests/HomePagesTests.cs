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
            Run = (action, _, _) => Did($"{action}"), UpdateLocalGuard = () => Did("own"), ForgetWarning = () => did.Add("forget")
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
        TrendReport = new TrendReport { SnapshotsAnalyzed = 3, Summary = "Free space went down.", Indicators = [new TrendIndicator { Metric = "Free space", Direction = "Down", Detail = "12 GB less.", Status = HealthStatus.AttentionRequired }] }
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

        Assert.Equal(["Fix now", "Can wait"], Home.Groups.Select(g => g.Heading));
        Assert.Equal(report.Items.Where(i => i.Urgency != TodoUrgency.NotChecked).Select(i => i.Title), Home.Groups.SelectMany(g => g.Visible).Select(r => r.Title));
        Assert.Equal($"{report.ToFix} problems", Home.Title);
        Assert.Equal(Tone.Bad, Home.Score!.Tone);
        Assert.True(Home.IsSplit);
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
        Assert.Contains(Home.Groups.SelectMany(g => g.Visible), r => r.Title == "1 thing is not known yet");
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
    public void AProblemWithoutAButton_ShowsTheSteps_AndThePlaceInTheApp()
    {
        _home.Show(Troubled(), null);
        var byHand = _home.Build("home/security.uac")!;
        Assert.Empty(byHand.Buttons);
        Assert.Equal(["1", "2", "3"], byHand.Groups[0].Visible.Cast<TextRow>().Select(r => r.Number));

        string? opened = null;
        _home.Opened = path => opened = path;
        var inTheApp = _home.Build("home/diagnostics.path.missing")!;
        Assert.Single(inTheApp.Buttons)!.Command.Execute(null);
        Assert.Equal("Diagnostics/Path", opened);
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
        Assert.Equal("This is solved", _home.Build("home/hint/0")!.Title);
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)] // no button that does nothing
    public void WhileSomethingRuns_StopIsThereOnlyIfItWorks(bool canStop, int buttons)
    {
        _home.ShowWork(new RunningWork("Checking drives", canStop));
        Assert.Equal((buttons, "Checking drives"), (Home.Buttons.Count, Home.Lead));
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
        var pages = new Dictionary<string, Page>(StringComparer.Ordinal);
        var open = new Queue<string>(["home"]);
        while (open.TryDequeue(out var path))
        {
            if (!path.StartsWith("home", StringComparison.Ordinal) || pages.ContainsKey(path)) continue;
            var page = home.Build(path)!;
            pages[path] = page;
            foreach (var group in page.Groups) group.IsOpen = true;
            foreach (var row in page.Groups.SelectMany(g => g.Visible).Append(page.Hint).OfType<Row>().Where(r => r.Path is not null)) open.Enqueue(row.Path!);
        }

        return pages;
    }
}
