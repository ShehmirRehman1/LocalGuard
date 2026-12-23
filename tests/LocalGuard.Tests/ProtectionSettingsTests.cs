using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class ProtectionSettingsTests : IDisposable
{
    private const string WDigest = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-protect-").FullName;
    private readonly LocalGuardDb _db;

    public ProtectionSettingsTests() => _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, true);
    }

    private static ProtectionSetting Setting(string id) => ProtectionCatalog.Find(id)!;

    private static SecurityPosture Read(FakeRegistry registry, DefenderPreferences? defender = null)
    {
        var posture = new SecurityPosture();
        new ProtectionReader(registry).AddTo(posture, defender ?? new DefenderPreferences(true, 0, 0, 2, 0, DefenderPreferences.ReadAttackRules(null, null)));
        return posture;
    }

    [Fact]
    public void Catalog_IsCompleteAndConsistent()
    {
        Assert.Equal(ProtectionCatalog.All.Count, ProtectionCatalog.All.Select(s => s.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.All(ProtectionCatalog.All, s =>
        {
            Assert.True(s.IsOn(s.OnValue));
            Assert.Contains(s.OnValue, s.KnownValues);
            Assert.Contains(s.KnownValues, v => !s.IsOn(v));
            Assert.False(string.IsNullOrWhiteSpace(s.WhatChanges));
            Assert.False(string.IsNullOrWhiteSpace(s.MayBreak));
            Assert.Null(ProtectionCatalog.ValidateChange(s.Id, null));
            // Optional extras must be off on a fresh Windows; otherwise they would belong with the checks
            if (s.IsExtra) Assert.False(s.IsOn(null));
        });
    }

    [Fact]
    public void FreshWindows_PassesTheChecks_AndExtrasAreOnlyOffers()
    {
        var posture = Read(new FakeRegistry());

        Assert.NotEmpty(posture.Checks);
        Assert.All(posture.Checks, c => Assert.Equal(HealthStatus.Healthy, c.Status));
        Assert.All(posture.ExtraProtections, e => Assert.False(e.IsOn));
        Assert.Equal(ProtectionCatalog.All.Count(s => s.IsExtra), posture.ExtraProtections.Count);
    }

    [Fact]
    public void WeakenedSetting_IsReportedWithAFix()
    {
        var check = Read(new FakeRegistry().Set(RegistryArea.Machine, WDigest, "UseLogonCredential", 1)).Checks.Single(c => c.ProtectionId == "plain-passwords");

        Assert.Equal(HealthStatus.Critical, check.Status);
        Assert.Equal(BrokerActionId.ProtectionTurnOn, check.SuggestedBrokerAction);
    }

    [Fact]
    public void InstallerElevation_NeedsBothSwitchesToBeAProblem()
    {
        const string path = @"SOFTWARE\Policies\Microsoft\Windows\Installer";
        var registry = new FakeRegistry().Set(RegistryArea.Machine, path, "AlwaysInstallElevated", 1);
        Assert.Equal(HealthStatus.Healthy, Read(registry).Checks.Single(c => c.ProtectionId == "installer-elevation").Status);
        registry.Set(RegistryArea.User, path, "AlwaysInstallElevated", 1);
        Assert.Equal(HealthStatus.Critical, Read(registry).Checks.Single(c => c.ProtectionId == "installer-elevation").Status);
    }

    [Fact]
    public void ProcessorProtection_IsOffOnlyWhenWindowsReadsTheSwitch()
    {
        const string path = @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
        HealthStatus Status(FakeRegistry r) => Read(r).Checks.Single(c => c.ProtectionId == "processor-holes").Status;

        var registry = new FakeRegistry().Set(RegistryArea.Machine, path, "FeatureSettingsOverride", 3);
        Assert.Equal(HealthStatus.Healthy, Status(registry));
        Assert.Equal(HealthStatus.AttentionRequired, Status(registry.Set(RegistryArea.Machine, path, "FeatureSettingsOverrideMask", 3)));
        Assert.Equal(HealthStatus.Healthy, Status(registry.Set(RegistryArea.Machine, path, "FeatureSettingsOverride", 72)));
    }

    [Theory]
    [InlineData("automatic-updates", @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", 1)]
    [InlineData("old-password-copy", @"SYSTEM\CurrentControlSet\Control\Lsa", "NoLMHash", 0)]
    [InlineData("readable-network-password", @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "EnablePlainTextPassword", 1)]
    [InlineData("account-names", @"SYSTEM\CurrentControlSet\Control\Lsa", "RestrictAnonymousSAM", 0)]
    [InlineData("nameless-access", @"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters", "RestrictNullSessAccess", 0)]
    [InlineData("crash-takeover", @"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "DisableExceptionChainValidation", 1)]
    [InlineData("library-search", @"SYSTEM\CurrentControlSet\Control\Session Manager", "SafeDllSearchMode", 0)]
    public void SafeDefaultThatWasSwitchedOff_IsReported(string id, string path, string name, int value)
    {
        var check = Read(new FakeRegistry().Set(RegistryArea.Machine, path, name, value)).Checks.Single(c => c.ProtectionId == id);
        Assert.NotEqual(HealthStatus.Healthy, check.Status);
        Assert.Equal(BrokerActionId.ProtectionTurnOn, check.SuggestedBrokerAction);
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(2, false)] // only records
    [InlineData(5, false)]
    [InlineData(6, true)]
    public void AttackRule_IsOnOnlyWhenItStopsSomething(int mode, bool isOn)
    {
        const string rule = "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550";
        var posture = Read(new FakeRegistry(), new DefenderPreferences(true, 0, 0, 2, 0, DefenderPreferences.ReadAttackRules([rule], new byte[] { (byte)mode })));

        Assert.Equal(isOn, posture.ExtraProtections.Single(e => e.Id == "rule-mail-programs").IsOn);
        Assert.False(posture.ExtraProtections.Single(e => e.Id == "rule-ransomware").IsOn);
    }

    [Fact]
    public void AttackRules_AreUnknownWhenDefenderHidesThem()
    {
        Assert.Empty(DefenderPreferences.ReadAttackRules(null, null)!);
        Assert.Null(DefenderPreferences.ReadAttackRules(["N/A: Must be an administrator to view"], new byte[] { 1 }));
        Assert.Null(DefenderPreferences.ReadAttackRules(["be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"], null));
        Assert.Null(Read(new FakeRegistry(), new DefenderPreferences(true, 0, 0, 2, 0, null)).ExtraProtections.Single(e => e.Id == "rule-mail-programs").IsOn);
    }

    [Fact]
    public void AutomaticSignIn_IsReported_WithoutEverCopyingThePassword()
    {
        const string winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        var registry = new FakeRegistry().Set(RegistryArea.Machine, winlogon, "AutoAdminLogon", "1").Set(RegistryArea.Machine, winlogon, "DefaultPassword", "hunter2");

        var check = new ProtectionReader(registry).CheckAutomaticSignIn();

        Assert.Equal(HealthStatus.Critical, check.Status);
        Assert.DoesNotContain("hunter2", System.Text.Json.JsonSerializer.Serialize(check), StringComparison.Ordinal);
    }

    [Fact]
    public void DefenderSettings_AreLeftOutWhenAnotherAntivirusIsInCharge_AndUnknownWhenUnreadable()
    {
        var other = Read(new FakeRegistry(), new DefenderPreferences(false, null, null, null));
        Assert.DoesNotContain(other.Checks, c => c.ProtectionId == "cloud-protection");
        Assert.DoesNotContain(other.ExtraProtections, e => e.Id == "network-protection");

        var unreadable = Read(new FakeRegistry(), new DefenderPreferences(true, null, null, null));
        Assert.Equal(HealthStatus.Unknown, unreadable.Checks.Single(c => c.ProtectionId == "cloud-protection").Status);
        Assert.Null(unreadable.ExtraProtections.Single(e => e.Id == "network-protection").IsOn);
    }

    [Theory]
    [InlineData(BrokerActionId.ProtectionTurnOn, "plain-passwords", null, true)]
    [InlineData(BrokerActionId.ProtectionTurnOn, "plain-passwords", "1", false)]
    [InlineData(BrokerActionId.ProtectionTurnOn, "something-else", null, false)]
    [InlineData(BrokerActionId.ProtectionTurnOn, null, null, false)]
    [InlineData(BrokerActionId.ProtectionUndo, "plain-passwords", "1", true)]
    [InlineData(BrokerActionId.ProtectionUndo, "plain-passwords", ProtectionCatalog.NotSet, true)]
    [InlineData(BrokerActionId.ProtectionUndo, "plain-passwords", null, false)]
    [InlineData(BrokerActionId.ProtectionUndo, "plain-passwords", "7", false)]
    [InlineData(BrokerActionId.ProtectionUndo, "plain-passwords", "1 /f & calc", false)]
    [InlineData(BrokerActionId.ProtectionUndo, "network-protection", ProtectionCatalog.NotSet, false)]
    [InlineData(BrokerActionId.ProtectionUndo, "rule-mail-programs", ProtectionCatalog.NotSet, true)]
    [InlineData(BrokerActionId.ProtectionUndo, "rule-mail-programs", "2", true)]
    [InlineData(BrokerActionId.ProtectionUndo, "rule-mail-programs", "3", false)]
    public void Broker_AcceptsOnlyListedSettingsAndValues(BrokerActionId action, string? id, string? previous, bool valid) =>
        Assert.Equal(valid, BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = action, TargetId = id, TargetVersion = previous }).IsValid);

    [Fact]
    public void Broker_CommandsAreFixed()
    {
        const string sys = @"C:\Windows\System32";
        var (file, args) = ProtectionCommands.Build(BrokerActionId.ProtectionTurnOn, "plain-passwords", null, sys);
        Assert.EndsWith("reg.exe", file, StringComparison.Ordinal);
        Assert.Equal(["add", $@"HKLM\{WDigest}", "/v", "UseLogonCredential", "/t", "REG_DWORD", "/d", "0", "/f"], args);

        Assert.Equal(["delete", $@"HKLM\{WDigest}", "/v", "UseLogonCredential", "/f"], ProtectionCommands.Build(BrokerActionId.ProtectionUndo, "plain-passwords", ProtectionCatalog.NotSet, sys).Args);
        Assert.Equal("1", ProtectionCommands.Build(BrokerActionId.ProtectionUndo, "plain-passwords", "1", sys).Args[7]);
        Assert.Equal(["-NoProfile", "-Command", "Set-MpPreference -EnableNetworkProtection 1"], ProtectionCommands.Build(BrokerActionId.ProtectionTurnOn, "network-protection", null, sys).Args);

        const string rule = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550";
        Assert.Equal($"Add-MpPreference -AttackSurfaceReductionRules_Ids {rule} -AttackSurfaceReductionRules_Actions 1", ProtectionCommands.Build(BrokerActionId.ProtectionTurnOn, "rule-mail-programs", null, sys).Args[2]);
        Assert.Equal($"Remove-MpPreference -AttackSurfaceReductionRules_Ids {rule}", ProtectionCommands.Build(BrokerActionId.ProtectionUndo, "rule-mail-programs", ProtectionCatalog.NotSet, sys).Args[2]);
        Assert.Equal($"Add-MpPreference -AttackSurfaceReductionRules_Ids {rule} -AttackSurfaceReductionRules_Actions 2", ProtectionCommands.Build(BrokerActionId.ProtectionUndo, "rule-mail-programs", "2", sys).Args[2]);
    }

    [Fact]
    public void Undo_RemembersNotSetApartFromZero()
    {
        Assert.Null(_db.GetProtectionUndo("autoplay"));
        _db.SaveProtectionUndo("autoplay", null);
        Assert.Equal(ProtectionCatalog.NotSet, _db.GetProtectionUndo("autoplay"));
        _db.SaveProtectionUndo("autoplay", 145);
        Assert.Equal("145", _db.GetProtectionUndo("autoplay"));
        _db.RemoveProtectionUndo("autoplay");
        Assert.Null(_db.GetProtectionUndo("autoplay"));
    }

    private (SecurityViewModel Page, List<(BrokerActionId Action, string? Target, string? Version)> Calls) Page(bool succeeds)
    {
        var calls = new List<(BrokerActionId, string?, string?)>();
        var page = new SecurityViewModel(new LocalAdvisoryService(_dir), _db,
            (action, target, version, _) => { calls.Add((action, target, version)); return Task.FromResult(succeeds); },
            () => true, () => { }, _ => { }, () => { });
        return (page, calls);
    }

    private static DeviceScanSnapshot Snapshot(int? value)
    {
        var registry = new FakeRegistry();
        if (value is { } v) registry.Set(RegistryArea.Machine, Setting("autoplay").KeyPath, Setting("autoplay").ValueName, v);
        return new DeviceScanSnapshot { SecurityPosture = Read(registry) };
    }

    [Fact]
    public async Task TurningOn_RemembersTheOldValue_AndUndoPutsItBack()
    {
        var (page, calls) = Page(succeeds: true);
        page.UpdateFromSnapshot(Snapshot(145));
        var row = page.ExtraProtections.Single(r => r.State.Id == "autoplay");
        Assert.True(row.CanTurnOn);
        Assert.False(row.CanUndo);

        await page.TurnOnProtectionCommand.ExecuteAsync(row);
        page.UpdateFromSnapshot(Snapshot(255));
        row = page.ExtraProtections.Single(r => r.State.Id == "autoplay");
        Assert.False(row.CanTurnOn);
        Assert.True(row.CanUndo);

        await page.UndoProtectionCommand.ExecuteAsync(row);
        Assert.Equal([(BrokerActionId.ProtectionTurnOn, "autoplay", null), (BrokerActionId.ProtectionUndo, "autoplay", "145")], calls);
        Assert.Null(_db.GetProtectionUndo("autoplay"));
    }

    [Fact]
    public async Task CancelledChange_LeavesNothingToUndo()
    {
        var (page, _) = Page(succeeds: false);
        page.UpdateFromSnapshot(Snapshot(null));
        await page.TurnOnProtectionCommand.ExecuteAsync(page.ExtraProtections.Single(r => r.State.Id == "autoplay"));
        Assert.Null(_db.GetProtectionUndo("autoplay"));
    }

    [Fact]
    public async Task FixedCheck_CanBeUndoneFromTheSamePlace()
    {
        var (page, calls) = Page(succeeds: true);
        SecurityPosture Weak(int v) => Read(new FakeRegistry().Set(RegistryArea.Machine, WDigest, "UseLogonCredential", v));
        page.UpdateFromSnapshot(new DeviceScanSnapshot { SecurityPosture = Weak(1) });
        page.SelectedSecurityCheck = page.SecurityChecks.Single(c => c.ProtectionId == "plain-passwords");
        await page.RunSecurityActionCommand.ExecuteAsync(page.SelectedSecurityCheck);
        page.UpdateFromSnapshot(new DeviceScanSnapshot { SecurityPosture = Weak(0) });

        Assert.True(page.SelectedCheckCanUndo);
        await page.UndoSelectedCheckCommand.ExecuteAsync(null);
        Assert.Equal((BrokerActionId.ProtectionUndo, "plain-passwords", "1"), calls[^1]);
    }

    [Fact]
    public void HomePageFinding_LeadsToTheSecurityPage_SoTheOldValueIsRemembered()
    {
        var snapshot = new DeviceScanSnapshot { SecurityPosture = Read(new FakeRegistry().Set(RegistryArea.Machine, WDigest, "UseLogonCredential", 1)) };
        var finding = LocalGuard.Core.Rules.DiagnosticRuleEngine.Evaluate(snapshot).Findings.Single(f => f.RuleId == "security.protection.plain-passwords");
        Assert.Null(finding.SuggestedBrokerAction);
        Assert.Equal("ReviewSecurityPosture", LocalGuard.Core.Reports.LocalGuardActionCatalog.ResolveForFinding(finding).ActionId);
    }

    [Fact]
    public void Confirmation_SaysWhatMayBreakAndHowToUndo()
    {
        var spec = ActionConfirmationSpec.FromBrokerAction(BrokerActionId.ProtectionTurnOn, "folder-protection", "x");
        Assert.Contains(Setting("folder-protection").MayBreak, spec.WhatChanges, StringComparison.Ordinal);
        Assert.Contains("Undo", spec.UndoNote, StringComparison.Ordinal);
        Assert.Equal(Setting("folder-protection").Title, spec.Target);
    }

    [Theory]
    [InlineData("""{"Paths":[],"Processes":[],"Extensions":[]}""", HealthStatus.Healthy)]
    [InlineData("""{"Paths":["D:\\Games\\Example"],"Processes":[],"Extensions":[]}""", HealthStatus.Healthy)]
    [InlineData("""{"Paths":["C:\\"],"Processes":[],"Extensions":[]}""", HealthStatus.AttentionRequired)]
    [InlineData("""{"Paths":["C:\\Users\\user\\AppData\\Local\\Temp"],"Processes":[],"Extensions":[]}""", HealthStatus.AttentionRequired)]
    [InlineData("""{"Paths":["C:\\Users\\user\\Downloads\\"],"Processes":[],"Extensions":[]}""", HealthStatus.AttentionRequired)]
    [InlineData("""{"Paths":[],"Processes":[],"Extensions":[".exe"]}""", HealthStatus.AttentionRequired)]
    [InlineData("""{"Paths":[],"Processes":["powershell.exe"],"Extensions":[]}""", HealthStatus.AttentionRequired)]
    public void AntivirusBlindSpots_AreJudgedByWhatTheyHide(string exclusions, HealthStatus expected)
    {
        var snapshot = new DeviceScanSnapshot();
        Assert.True(PrivilegedProbeApplier.TryApplyJson(snapshot, $$"""{"CapturedUtc":"2026-12-22T00:00:00Z","DefenderExclusions":{{exclusions}}}"""));
        Assert.Equal(expected, snapshot.SecurityPosture.Checks.Single(c => c.Id == "defender.exclusions").Status);
    }
}
