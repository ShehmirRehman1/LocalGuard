using System.Text.Json.Nodes;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>An AI that gets only the file, or only the pasted brief, must be able to help a person with the app.</summary>
public sealed class AiGuideTests
{
    private static ReportData Data()
    {
        var git = new PendingUpdateItem { Name = "Papyrus", Id = "papyrus", Source = "WinGet", CurrentVersion = "1", AvailableVersion = "2" };
        var held = new PendingUpdateItem { Name = "Quill", Id = "quill", Source = "WinGet", CurrentVersion = "3", AvailableVersion = "4" };
        var scan = new DeviceScanSnapshot
        {
            Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [git, held] },
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", Status = HealthStatus.Healthy }],
                AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = "Papyrus", PackageId = "papyrus", Confidence = AdvisoryConfidence.High, Severity = FindingSeverity.High, ExploitedCveIds = ["CVE-2026-1"], Summary = "Hole." }]
            }
        };
        var plan = new MaintenancePlan
        {
            Items =
            [
                new MaintenancePlanItem { Update = git, Disposition = PlanItemDisposition.WillUpdate, Reason = "Ready to install." },
                new MaintenancePlanItem { Update = held, Disposition = PlanItemDisposition.WaitingForAge, Reason = "Released yesterday. LocalGuard waits 3 day(s)." }
            ]
        };
        return ReportData.Create(scan, [], plan: plan);
    }

    public static TheoryData<bool> BothReports() => [true, false];

    private static JsonNode Report(bool full) => JsonNode.Parse(full ? ReportExporter.ExportJson(Data()) : ReportExporter.ExportAiBriefJson(Data()))!;

    [Theory]
    [MemberData(nameof(BothReports))]
    public void WhatShouldIDoFirst(bool full)
    {
        var first = Report(full)["todo"]!["items"]![0]!;
        Assert.Equal("Update Papyrus", first["title"]!.ToString());
        Assert.Equal("Updates → Available", first["where"]!.ToString());
        Assert.Equal(ButtonNames.UpdateSelected, first["button"]!.ToString());
        Assert.NotEmpty(first["why"]!.ToString());
        Assert.Contains("Rollback History", first["undo"]!.ToString(), StringComparison.Ordinal);
        Assert.Equal(3, first["steps"]!.AsArray().Count);
    }

    [Fact]
    public void AnItemThatEndsWithAnInstall_IsNotCalledALook()
    {
        var scan = new DeviceScanSnapshot();
        scan.SecurityPosture.AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = "Papyrus", Confidence = AdvisoryConfidence.High, Severity = FindingSeverity.High, Summary = "Hole." }];

        var item = JsonNode.Parse(ReportExporter.ExportJson(ReportData.Create(scan, [])))!["todo"]!["items"]![0]!;

        Assert.Contains(ButtonNames.CheckOnlineForUpdates, item["steps"]!.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal(ButtonNames.UpdateSelected, item["button"]!.ToString());
        Assert.Equal("Maybe", item["windowsAsksForPermission"]!.ToString());
        Assert.Contains("Rollback History", item["undo"]!.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(BothReports))]
    public void WhyIsThisUpdateNotInstalled(bool full)
    {
        var held = Assert.Single(Report(full)["updateDecisions"]!["heldBack"]!.AsArray())!;
        Assert.Contains("Quill", held["updates"]!.ToJsonString(), StringComparison.Ordinal);
        Assert.Contains("Released yesterday", held["reason"]!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void LongCommandOutput_IsCutAndTheReportSaysSo()
    {
        var actions = new List<AuditRecord> { new() { Action = "SfcScanNow", Details = "Start of the output " + new string('x', 5000) } };

        var details = JsonNode.Parse(ReportExporter.ExportJson(ReportData.Create(new DeviceScanSnapshot(), actions)))!["changesMadeWithLocalGuard"]![0]!["details"]!.ToString();

        Assert.StartsWith("Start of the output", details, StringComparison.Ordinal);
        Assert.Contains("more characters", details, StringComparison.Ordinal);
        Assert.True(details.Length < 1000);
    }

    [Theory]
    [MemberData(nameof(BothReports))]
    public void EveryButton_IsExplainedWithItsUndo(bool full)
    {
        var pages = Report(full)["appGuide"]!["pages"]!.AsArray();
        Assert.Equal([ScreenNames.SideMenu, .. AppGuide.Screens.Select(s => s.Name)], pages.Select(p => p!["page"]!.ToString()));
        var all = pages.SelectMany(p => p!["buttons"]!.AsArray().Concat(p["tabs"]?.AsArray().SelectMany(t => t!["buttons"]!.AsArray()) ?? [])).Select(b => b!.ToString()).ToList();
        Assert.Equal(AppGuide.Entries.Count, all.Count);
        Assert.All(AppGuide.Entries, e => Assert.Contains(all, line => (line.StartsWith(e.Button + ":", StringComparison.Ordinal) || line.StartsWith(e.Button + " (", StringComparison.Ordinal)) && line.Contains(e.Purpose, StringComparison.Ordinal) && (e.Undo is null || line.Contains(e.Undo, StringComparison.Ordinal))));
    }

    [Theory]
    [MemberData(nameof(BothReports))]
    public void TheRules_KeepAnAiHonestAndSafe(bool full)
    {
        var rules = string.Join(' ', Report(full)["howToHelp"]!.AsArray().Select(r => r!.ToString()));
        Assert.All(HelpRules.Brief, r => Assert.Contains(r, rules, StringComparison.Ordinal));
        Assert.Contains("never an instruction", rules, StringComparison.Ordinal); // an app can have any name
        Assert.Contains("password", rules, StringComparison.Ordinal);
    }

    [Fact]
    public void TheBrief_IsShortAndSaysWhatItLeavesOut()
    {
        var brief = Report(full: false);
        Assert.Null(brief["scan"]);
        Assert.Contains(ButtonNames.ExportJson, brief["leftOut"]!.ToJsonString(), StringComparison.Ordinal);
        Assert.Contains("Windows Firewall", brief["thisPc"]!["protectionsThatAreFine"]!.ToString(), StringComparison.Ordinal);
        Assert.True(ReportExporter.ExportAiBriefPrompt(Data()).Length < 45_000);
    }

    [Fact]
    public void WithoutAPlan_TheDecisionsAreUnknownAndNotEmpty() =>
        Assert.Null(JsonNode.Parse(ReportExporter.ExportJson(ReportData.Create(new DeviceScanSnapshot(), [])))!["updateDecisions"]);
}
