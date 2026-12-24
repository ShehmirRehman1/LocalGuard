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

        Assert.Equal(["Open Updates.", "Tick Papyrus.", "Click Update Selected."], item.Steps);
        Assert.Equal(ButtonNames.UpdateSelected, item.Place?.Entry?.Button);
        Assert.Equal(("Papyrus", "1.0 → 2.0", true), (item.RowName, item.RowDetail, item.IsTicked));
    }

    [Fact]
    public void AHeldBackUpdate_SaysWhyAndUsesTheButtonThatStillWorks()
    {
        var update = Update("Papyrus");
        var scan = Scan(update);
        scan.SecurityPosture.AdvisoryMatches = [Hole("Papyrus")];

        var item = Assert.Single(TodoList.Build(scan, Plan(update, PlanItemDisposition.SkippedByPolicy, "Version pinned by user at 1.0.")).Items);

        Assert.Equal(ButtonNames.UpdateThisPackage, item.Place?.Entry?.Button);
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
        Assert.Contains("Windows Desktop Runtime", item.Why, StringComparison.Ordinal);
    }

    [Fact]
    public void ManyUpdatesWithHoles_AreOneItemThatNamesThemAll()
    {
        var names = Enumerable.Range(1, 8).Select(i => $"App {i}").ToList();
        var scan = Scan([.. names.Select(Update)]);
        scan.SecurityPosture.AdvisoryMatches = [.. names.Select(n => Hole(n))];

        var item = Assert.Single(TodoList.Build(scan, null).Items);

        Assert.Equal("Update 8 apps", item.Title);
        Assert.All(names, n => Assert.Contains(n, item.Why, StringComparison.Ordinal));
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
        Assert.Equal(["Open Security.", "Select Windows Firewall.", "Click Fix This Setting."], items[0].Steps);
        Assert.Null(items[1].Place);
        Assert.True(items[1].Steps.Count >= 3);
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
        Assert.Contains("Security chip (TPM)", item.Why, StringComparison.Ordinal);
        Assert.Contains("It does not report its wear", item.Note, StringComparison.Ordinal);
        Assert.Equal(ButtonNames.ProbeFirmware, item.Place?.Entry?.Button);
    }

    [Fact]
    public void AScanWithoutInternet_DoesNotLookUpToDate()
    {
        var item = Assert.Single(TodoList.Build(new DeviceScanSnapshot(), null).Items);
        Assert.Equal((TodoUrgency.NotChecked, ButtonNames.CheckOnlineForUpdates), (item.Urgency, item.Place?.Entry?.Button));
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
