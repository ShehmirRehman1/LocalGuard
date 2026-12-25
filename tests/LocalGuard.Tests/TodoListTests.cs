using System.Text.RegularExpressions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What the reports tell a person to do, in which order, and where to click.</summary>
public sealed partial class TodoListTests
{
    private static VulnerabilityAdvisoryMatch Hole(string app, FindingSeverity severity = FindingSeverity.High, params string[] exploited) => new()
    {
        AdvisoryId = "CVE-2026-1", ProductName = app, PackageId = app, InstalledVersion = "1.0", Severity = severity,
        Confidence = AdvisoryConfidence.High, Summary = "This version has 2 known security holes.", Remediation = "Update to version 2.0 or newer.",
        CveIds = ["CVE-2026-1"], ExploitedCveIds = [.. exploited]
    };

    private static PendingUpdateItem Update(string app) => new() { Name = app, Id = app, Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "2.0" };

    private static DeviceScanSnapshot Scan(params PendingUpdateItem[] updates) => new()
    {
        Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [.. updates] }
    };

    private static MaintenancePlan Plan(PendingUpdateItem update, PlanItemDisposition disposition, string reason) =>
        new() { Items = [new MaintenancePlanItem { Order = 1, Update = update, Disposition = disposition, Reason = reason }] };

    [Fact]
    public void AttackedHoles_ComeBeforeEverythingElse()
    {
        var scan = Scan(Update("Quiet App"), Update("Attacked App"), Update("Plain App"));
        scan.OsInfo.PendingReboot = true;
        scan.SecurityPosture.AdvisoryMatches = [Hole("Quiet App"), Hole("Attacked App", FindingSeverity.High, "CVE-2026-1")];
        scan.Findings = [new DiagnosticFinding { RuleId = "os.pending-reboot", Severity = FindingSeverity.Medium, Title = "Restart" }];

        var items = TodoList.Build(scan, null).Items;

        Assert.Equal("Update Attacked App", items[0].Title);
        Assert.Equal(TodoUrgency.FixNow, items[0].Urgency);
        Assert.Contains(items, i => i.Title == "Update Quiet App" && i.Urgency == TodoUrgency.FixSoon);
        Assert.Equal(items.OrderBy(i => i.Urgency).Select(i => i.Id), items.Select(i => i.Id));
    }

    [Fact]
    public void AHoleWithAnUpdate_SaysWhereToClick()
    {
        var scan = Scan(Update("Papyrus"));
        scan.SecurityPosture.AdvisoryMatches = [Hole("Papyrus")];

        var item = Assert.Single(TodoList.Build(scan, null).Items);

        Assert.Equal(["Open Updates.", "Choose WinGet.", "Click Update beside Papyrus."], item.Steps);
        Assert.Equal("updates/winget", item.Place?.Path);
        Assert.Equal(("Papyrus", "1.0 → 2.0"), (item.RowName, item.RowDetail));
    }

    [Fact]
    public void AHeldBackUpdate_SaysWhyAndUsesTheButtonThatStillWorks()
    {
        var update = Update("Papyrus");
        var scan = Scan(update);
        scan.SecurityPosture.AdvisoryMatches = [Hole("Papyrus")];

        var item = Assert.Single(TodoList.Build(scan, Plan(update, PlanItemDisposition.SkippedByPolicy, "Version pinned by user at 1.0.")).Items);

        Assert.Equal(ButtonNames.Update, item.Place?.Entry?.Button);
        Assert.Contains("pinned by user", item.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void AHoleWithoutAnUpdate_IsNotSentToAButtonThatCannotHelp()
    {
        var scan = Scan();
        scan.SecurityPosture.AdvisoryMatches = [Hole("Papyrus")];
        Assert.Null(Assert.Single(TodoList.Build(scan, null).Items).Place);

        scan.Updates.FromMakers = [new MakerUpdate { Name = "Papyrus", InstalledVersion = "1.0", NewVersion = "2.0" }];
        Assert.Equal(ButtonNames.UpdateFromMaker, Assert.Single(TodoList.Build(scan, null).Items).Place?.Entry?.Button);
    }

    [Fact]
    public void AnAppWithoutFixes_IsReplacedAndTwinsAreOneItem()
    {
        var runtime = Hole(".NET Runtime", FindingSeverity.Medium);
        var desktop = Hole("Windows Desktop Runtime", FindingSeverity.Medium);
        foreach (var match in new[] { runtime, desktop }) (match.AdvisoryId, match.Summary, match.Remediation, match.CveIds) = ("NO-MORE-FIXES", "Version 8 stopped getting fixes.", "Move to version 10.", []);
        var scan = Scan();
        scan.SecurityPosture.AdvisoryMatches = [runtime, desktop];

        var item = Assert.Single(TodoList.Build(scan, null).Items);

        Assert.Equal(ButtonNames.Uninstall, item.Place?.Entry?.Button);
        Assert.Equal([".NET Runtime", "Windows Desktop Runtime"], item.Things.Select(t => t.Name));
    }

    [Fact]
    public void ManyUpdatesWithHoles_AreOneItemThatNamesThemAll()
    {
        var names = Enumerable.Range(1, 8).Select(i => $"App {i}").ToList();
        var scan = Scan([.. names.Select(Update)]);
        scan.SecurityPosture.AdvisoryMatches = [.. names.Select(n => Hole(n))];

        var item = Assert.Single(TodoList.Build(scan, null).Items);

        Assert.Equal("Update 8 apps", item.Title);
        Assert.Equal(names, item.Things.Select(t => t.Name));
        Assert.All(item.Things, t => Assert.Equal("1.0 → 2.0", t.Detail));
    }

    [Fact]
    public void OtherUpdates_AreCountedWithoutThoseThatAreHeldBack()
    {
        var (ready, held) = (Update("Ready"), Update("Held"));
        var plan = new MaintenancePlan
        {
            Items =
            [
                new MaintenancePlanItem { Update = ready, Disposition = PlanItemDisposition.WillUpdate },
                new MaintenancePlanItem { Update = held, Disposition = PlanItemDisposition.WaitingForAge, Reason = "Released yesterday." }
            ]
        };

        var item = Assert.Single(TodoList.Build(Scan(ready, held), plan).Items);

        Assert.Equal("Install 1 update", item.Title);
        Assert.Contains("1 more is held back", item.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void ASettingLocalGuardCanFix_LeadsToItsButton_AndOthersGetWindowsSteps()
    {
        var scan = Scan();
        scan.SecurityPosture.Checks =
        [
            new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", Status = HealthStatus.Critical, PlainSummary = "It is off.", SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles },
            new SecurityCheckResult { Id = "uac", Title = "User Account Control (UAC)", Status = HealthStatus.AttentionRequired, PlainSummary = "It does not ask.", RecommendedActionText = "Set UAC to prompt." },
            new SecurityCheckResult { Id = "secureboot", Title = "Secure Boot", Status = HealthStatus.Healthy }
        ];

        var items = TodoList.Build(scan, null).Items;

        Assert.Equal(["Turn on Windows Firewall", "Let Windows ask before big changes"], items.Select(i => i.Title));
        Assert.Equal(["Open Security.", "Choose Windows protection.", "Turn on the switch beside Windows Firewall."], items[0].Steps);
        Assert.Null(items[1].Place);
        Assert.True(items[1].Steps.Count >= 3);
    }

    /// <summary>A PC with something in every place where a sentence used to name things with commas between them.</summary>
    internal static DeviceScanSnapshot Many()
    {
        var scan = Scan([.. Enumerable.Range(1, 12).Select(i => Update($"Waiting {i}"))]);
        scan.Updates.FailedChecks = ["Chocolatey", "npm"];
        scan.Updates.Uncovered = [new() { Name = "By Hand 1.0", Version = "1.0", OfferedVersion = "2.0", Reason = UncoveredReason.NewerExists }, new() { Name = "Alone 1.0", Version = "1.0" }, new() { Name = "Alone 2", Version = "2" }];
        scan.HardwareInfo.RecentCrashes = [.. new[] { "Alpha.exe", "Beta.exe", "Alpha.exe", "Gamma.exe", "Delta.exe" }.Select((n, i) => new ReliabilityEvent { ProductName = n, Source = "Application Error", TimestampUtc = DateTimeOffset.UtcNow.AddHours(-i) })];
        scan.Diagnostics.CommandShadows = [new() { Command = "python", WinningPath = @"C:\A\python.exe", ShadowedPaths = [@"C:\B\python.exe"] }, new() { Command = "git", WinningPath = @"C:\A\git.exe", ShadowedPaths = [@"C:\B\git.exe"] }];
        scan.Network.Doors = [new() { Name = "Old Game", IsGone = true, Openings = ["TCP, port 8080"] }, new() { Name = "Old Tool", IsGone = true, Openings = ["TCP", "UDP"] }];
        scan.Findings = LocalGuard.Core.Rules.DiagnosticRuleEngine.Evaluate(scan).Findings;
        return scan;
    }

    [Fact]
    public void WhatAProblemIsAbout_IsAList_AndNotASentenceWithCommas()
    {
        var items = TodoList.Build(Many(), null).Items;

        Assert.Equal(12, items.Single(i => i.Id == "updates.pending").Things.Count);
        Assert.Equal([new TodoThing("By Hand", "1.0 → 2.0")], items.Single(i => i.Id == "updates.by-hand").Things);
        Assert.Equal(["Alone", "Alone 2"], items.Single(i => i.Id == "updates.unwatched").Things.Select(t => t.Name));
        Assert.Equal(["Chocolatey", "npm"], items.Single(i => i.Id == "updates.unknown").Things.Select(t => t.Name));
        var crashes = items.Single(i => i.Id == "hardware.reliability.crashes").Things;
        Assert.Equal("Alpha.exe", crashes[0].Name);
        Assert.StartsWith("2 times, last on", crashes[0].Detail, StringComparison.Ordinal);
        Assert.Equal(4, crashes.Count);
        Assert.Equal(["python", "git"], items.Single(i => i.Id == "diagnostics.path.shadowing").Things.Select(t => t.Name));
        Assert.Equal([new TodoThing("Old Game", "TCP, port 8080"), new TodoThing("Old Tool", "2 openings")], items.Single(i => i.Id == "network.doors.gone").Things);
        Assert.All(items.Where(i => i.Things.Count > 1), i => Assert.All(i.Things, t => Assert.DoesNotContain(t.Name, i.Why, StringComparison.Ordinal)));
    }

    [Fact]
    public void AnAppIsOnlyToBeUpdated_WhenThereIsAnUpdate()
    {
        var scan = Scan();
        scan.SecurityPosture.AdvisoryMatches = [Hole("Papyrus", FindingSeverity.High, "CVE-2026-1")];
        var without = Assert.Single(TodoList.Build(scan, null).Items);
        Assert.Equal(("Papyrus has 1 known hole", "Papyrus", "1.0"), (without.Title, without.AppName, without.Version));
        Assert.Equal([new TodoThing("CVE-2026-1", TodoThings.UsedInAttacks)], without.Things);

        scan.Updates.PendingUpdates = [Update("Papyrus")];
        var with = Assert.Single(TodoList.Build(scan, null).Items);
        Assert.Equal(("Update Papyrus", "1.0 → 2.0"), (with.Title, with.Version));
    }

    [Fact]
    public void DifferentTopics_HaveDifferentPictures()
    {
        string[] findings = ["security.startup.unsigned", "security.extensions.outside-store", "hardware.reliability.crashes", "hardware.reliability.unexpected-shutdowns", "diagnostics.path.shadowing", "diagnostics.path.missing", "network.doors.gone",
            "network.router.risky", "network.devices.new", "network.wifi.no-lock", "network.guard.old-list", "network.proxy.changed", "software.overlap.x", "updates.pending", "advisory.x", "os.pending-reboot", "os.lifecycle.eol", "hardware.disk.wear.x", "decl.recovery.none", "decl.drivers.old", "maintenance.cache.large"];
        var pictures = findings.Select(id => TodoList.IconFor(new DiagnosticFinding { RuleId = id })).ToList();
        Assert.Equal(pictures.Count, pictures.Distinct().Count());
    }

    [Fact]
    public void SmallHints_AreCountedButNotOnTheList()
    {
        var scan = Scan();
        scan.Findings = [new DiagnosticFinding { RuleId = "hardware.battery.wear", Severity = FindingSeverity.Low, Title = "Battery" }];

        var list = TodoList.Build(scan, null);

        Assert.Empty(list.Items);
        Assert.Equal("Battery", Assert.Single(list.SmallHints).Title);
    }

    [Fact]
    public void WhatCouldNotBeChecked_IsOneItemAtTheEnd()
    {
        var scan = Scan();
        scan.Coverage = new ScanCoverage
        {
            Checks =
            [
                new CheckRecord { Id = "security.tpm", Title = "Security chip (TPM)", Outcome = CheckOutcome.CouldNotCheck, Reason = "Windows shows this only to an administrator.", HowToFix = ScanCheckCatalog.AdminHint },
                new CheckRecord { Id = "hardware.battery", Title = "Battery", Outcome = CheckOutcome.CouldNotCheck, Reason = "It does not report its wear." }
            ]
        };

        var item = Assert.Single(TodoList.Build(scan, null).Items);

        Assert.Equal(TodoUrgency.NotChecked, item.Urgency);
        Assert.Equal("2 things are unknown", item.Title);
        Assert.Equal(["Security chip (TPM)", "Battery"], item.Things.Select(t => t.Name));
        Assert.Contains("It does not report its wear", item.Note, StringComparison.Ordinal);
        Assert.Equal(ButtonNames.ProbeFirmware, item.Place?.Entry?.Button);
    }

    [Fact]
    public void AScanWithoutInternet_DoesNotLookUpToDate()
    {
        var item = Assert.Single(TodoList.Build(new DeviceScanSnapshot(), null).Items);
        Assert.Equal((TodoUrgency.NotChecked, ButtonNames.LookForUpdates), (item.Urgency, item.Place?.Entry?.Button));
    }

    [Fact]
    public void EveryCheckOfWindows_HasWordsAnyoneUnderstands()
    {
        var platform = Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.Platform", "Windows");
        var ids = new[] { "WindowsSecurityPostureProvider.cs", "WindowsSecurityExtras.cs", "ExploitProtection.cs", "ProtectionReader.cs" }
            .SelectMany(f => CheckId().Matches(File.ReadAllText(Path.Combine(platform, f)))).Select(m => m.Groups["id"].Value)
            .Where(id => id != "defender.hardening").Distinct().ToList(); // that one only exists when all is well
        Assert.True(ids.Count >= 12, $"Only {ids.Count} checks were read.");
        Assert.All(ids, id =>
        {
            var scan = Scan();
            scan.SecurityPosture.Checks = [new SecurityCheckResult { Id = id, Title = "x", Status = HealthStatus.AttentionRequired }];
            var item = Assert.Single(TodoList.Build(scan, null).Items);
            Assert.False(item.Title.StartsWith("Fix: ", StringComparison.Ordinal), $"TodoTexts has no words for '{id}'.");
        });
    }

    [GeneratedRegex(@"\bId = ""(?<id>[a-z][\w.]+)""", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex CheckId();
}
