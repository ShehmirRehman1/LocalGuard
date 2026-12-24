using System.Text.RegularExpressions;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Where a report sends a person for each kind of finding.</summary>
public sealed partial class FindingPlacesTests
{
    [Fact]
    public void EveryKindOfFinding_HasAPlace()
    {
        var kinds = RuleIds().ToList();
        Assert.True(kinds.Count > 25, $"Only {kinds.Count} kinds of findings were read.");
        Assert.All(kinds, id => Assert.True(FindingPlaces.For(new DiagnosticFinding { RuleId = id }, new()) is not null, $"FindingPlaces does not know '{id}'."));
    }

    [Theory]
    [InlineData("advisory.CVE-2026-1.gimp", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateSelected)]
    [InlineData("advisory.NO-MORE-FIXES.net", ScreenNames.Security, TabNames.Vulnerabilities, null)]
    [InlineData("software.overlap.git", ScreenNames.Applications, TabNames.Duplicates, ButtonNames.Uninstall)]
    [InlineData("diagnostics.path.missing", ScreenNames.Cleanup, TabNames.PathAndEnvironment, ButtonNames.CleanPath)]
    [InlineData("diagnostics.path.shadowing", ScreenNames.Cleanup, TabNames.PathAndEnvironment, null)] // cleaning does not solve this
    [InlineData("maintenance.cache.large", ScreenNames.Cleanup, TabNames.CacheCleanup, ButtonNames.CleanSelected)]
    [InlineData("updates.pending", ScreenNames.Updates, TabNames.Available, ButtonNames.UpdateSelected)]
    [InlineData("security.startup.unsigned", ScreenNames.Security, TabNames.StartupAndNetwork, null)]
    [InlineData("security.uac", ScreenNames.Security, TabNames.Posture, null)]
    [InlineData("reliability.after-update.git", ScreenNames.Recovery, TabNames.RollbackHistory, ButtonNames.RollBack)]
    public void AFinding_LeadsToTheRightPlace(string ruleId, string screen, string tab, string? button)
    {
        var place = FindingPlaces.For(new DiagnosticFinding { RuleId = ruleId, Title = "PATH restart cache" }, new());
        Assert.Equal((screen, tab, button), (place!.Screen, place.Tab!, place.Entry?.Button));
        Assert.Contains(place.AppScreen!.Tabs, t => t.Name == tab);
    }

    [Fact]
    public void ACheckThatLocalGuardCanFix_LeadsToItsButton()
    {
        var firewall = new SecurityCheckResult { Id = "firewall", Title = "Windows Firewall", SuggestedBrokerAction = BrokerActionId.EnableFirewallAllProfiles };
        var passwords = new SecurityCheckResult { Id = "protection.plain-passwords", ProtectionId = "plain-passwords", SuggestedBrokerAction = BrokerActionId.ProtectionTurnOn };
        var posture = new SecurityPosture { Checks = [firewall, passwords] };

        // A normal protection is on Posture, where the button has another name than on Exploit Protection
        Assert.Equal(ButtonNames.FixThisSetting, FindingPlaces.For(firewall).Entry?.Button);
        Assert.Equal((TabNames.Posture, ButtonNames.FixThisSetting), (FindingPlaces.For(passwords).Tab, FindingPlaces.For(passwords).Entry?.Button));
        Assert.Equal(ButtonNames.FixThisSetting, FindingPlaces.For(new DiagnosticFinding { RuleId = "security.protection.plain-passwords" }, posture)?.Entry?.Button);
    }

    [Fact]
    public void WhatWindowsHides_LeadsToTheAdministratorCheck()
    {
        var hidden = new SecurityCheckResult { Id = "tpm", Status = HealthStatus.Unknown };
        Assert.Equal(ButtonNames.CheckWithAdmin, FindingPlaces.For(hidden).Entry?.Button);
    }

    [Fact]
    public void ARestart_IsOutsideLocalGuard()
    {
        var place = FindingPlaces.For(new DiagnosticFinding { RuleId = "os.pending-reboot" }, new());
        Assert.Null(place!.AppScreen);
        Assert.Null(place.Entry);
    }

    private static IEnumerable<string> RuleIds() =>
        Directory.EnumerateFiles(Path.Combine(HonestRecordsTests.RepositoryRoot(), "src", "LocalGuard.Core", "Rules"))
            .SelectMany(f => RuleId().Matches(File.ReadAllText(f))).Select(m => m.Groups["id"].Value.Split('{')[0]).Where(id => id is not ("" or "security." or "os.leftover-files")) // for leftover files there is nothing to do
            .Distinct();

    [GeneratedRegex(@"(RuleId = \$?|""ruleId"": )""(?<id>[^""]+)""", RegexOptions.ExplicitCapture, 1000)]
    private static partial Regex RuleId();
}
