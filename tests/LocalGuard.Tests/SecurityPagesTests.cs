using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Platform;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Security. Nothing real is switched on or off.</summary>
public sealed class SecurityPagesTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    internal static DeviceScanSnapshot Scan()
    {
        var now = DateTimeOffset.UtcNow;
        var scan = new DeviceScanSnapshot();
        scan.Updates.PendingUpdates = [new PendingUpdateItem { Id = "Example.Browser", Name = "Example Browser", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "2.0" }];
        var posture = scan.SecurityPosture;
        posture.Checks =
        [
            Check("av.registered", "Antivirus", HealthStatus.Healthy, "Example Antivirus protects this PC."),
            Check("defender.pua", "Blocking of unwanted apps", HealthStatus.AttentionRequired, "Windows lets annoying apps through.", BrokerActionId.EnableDefenderPuaProtection),
            Check("firewall", "Windows Firewall", HealthStatus.Critical, "It is off.", BrokerActionId.EnableFirewallAllProfiles),
            Check("network.smbv1", "Old file sharing (SMBv1)", HealthStatus.AttentionRequired, "It is on.", BrokerActionId.DisableSmbV1),
            Check("tpm", "Security chip (TPM)", HealthStatus.Unknown, "Windows shows this only to administrators."),
            Check("uac", "Question before big changes (UAC)", HealthStatus.Healthy, "Windows asks."),
            new SecurityCheckResult { Id = "protection.plain-passwords", ProtectionId = "plain-passwords", Title = "Passwords kept out of memory", Status = HealthStatus.AttentionRequired, PlainSummary = "They are readable.", CurrentValue = 1, SuggestedBrokerAction = BrokerActionId.ProtectionTurnOn, RecommendedActionText = "Turn it on.", TechnicalDetails = "UseLogonCredential=1" }
        ];
        posture.ExtraProtections = [new ExtraProtection { Id = "autoplay", IsOn = false, CurrentValue = 145 }, new ExtraProtection { Id = "folder-protection", IsOn = true, CurrentValue = 1 }, new ExtraProtection { Id = "network-protection" }];
        posture.AsrRules = [new AsrRuleStatus { RuleId = "11111111-2222-3333-4444-555555555555", RuleName = "Block Office macros", Mode = "Audit" }];
        posture.AdvisoryMatches =
        [
            new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-0001", Source = "NVD", ProductName = "Example Tool", InstalledVersion = "3.1", Summary = "A known vulnerability.", CveIds = ["CVE-2026-0001"], Severity = FindingSeverity.Medium, Remediation = "Update it." },
            new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-0002", Source = "NVD", ProductName = "Example Browser", PackageId = "Example.Browser", InstalledVersion = "1.0", FixedInVersion = "2.0", Summary = "Two known vulnerabilities.", CveIds = ["CVE-2026-0002", "CVE-2026-0003"], ExploitedCveIds = ["CVE-2026-0003"], Severity = FindingSeverity.Critical, FoundUtc = now.AddDays(-4), Remediation = "Update it." }
        ];
        posture.HoleCoverage = new HoleCoverage { ListGeneratedUtc = now.AddHours(-5), AppsTotal = 9, AppsChecked = 6, DriversChecked = 120, Windows = WindowsPatchState.UpToDate, AppsWithoutData = ["Paint tool", "Notes"], AppsWithUnreadableVersion = ["Odd app"] };
        posture.ClosedHoles = [new ClosedHoleGroup { ProductName = "Example Archiver", CveIds = ["CVE-2025-0001"], FoundUtc = now.AddDays(-40), ClosedUtc = now.AddDays(-12) }];
        posture.StartupEntries =
        [
            new StartupEntry { Name = "Example Cloud", Command = @"C:\Apps\cloud.exe /background", Location = "Startup folder", IsAuthenticodeSigned = true, Publisher = "Example Inc." },
            new StartupEntry { Name = "Odd helper", Command = "helper.exe", ResolvedTargetPath = @"C:\Odd\helper.exe", Location = "Winlogon", IsAuthenticodeSigned = false, IsUnusual = true, WhyUnusual = "It replaces a part of the sign-in." }
        ];
        posture.ThirdPartyServices = [new ServiceSecurityEntry { ServiceName = "examplesvc", DisplayName = "Example Service", ImagePath = @"C:\Apps\service.exe", StartType = "Automatic", IsAuthenticodeSigned = true, Publisher = "Example Inc." }];
        posture.ScheduledTasks = [new ScheduledTaskEntry { TaskName = "Example Updater", Path = @"\Example\Updater", State = "Ready", Author = "Example Inc.", Action = @"C:\Apps\updater.exe", NextRun = "N/A" }];
        posture.NetworkListeners = [new NetworkListenerEntry { Protocol = "TCP", LocalAddress = "0.0.0.0", Port = 8080, ProcessId = 42, ProcessName = "webtool", IsExposedExternally = true }, new NetworkListenerEntry { Protocol = "TCP", LocalAddress = "127.0.0.1", Port = 5432, ProcessId = 43, ProcessName = "database" }];
        posture.CustomHostsEntries = ["0.0.0.0 ads.example.com"];
        posture.CustomHostsEntriesCount = 1;
        posture.BrowserExtensions = [new BrowserExtension { Id = "abc", Name = "Example Blocker", Version = "1.2", Browser = "Edge", Profile = "Default", IsOn = true, Abilities = ["read every website"] }];
        posture.KernelDrivers = [new KernelDriverFile { Path = @"C:\Windows\System32\drivers\example.sys", ShortHash = "abcdef", IsRunning = true }, new KernelDriverFile { Path = @"C:\Windows\System32\drivers\other.sys" }];
        return scan;
    }

    private static SecurityCheckResult Check(string id, string title, HealthStatus status, string text, BrokerActionId? fix = null) =>
        new() { Id = id, Title = title, Status = status, PlainSummary = text, TechnicalDetails = $"{id}=example", SuggestedBrokerAction = fix };

    internal static List<Page> EveryPage() => Task.Run(() =>
    {
        using var stage = new PageStage();
        List<Page> pages = [.. PageCrawler.Crawl(stage.SecurityPages, "security").Values];
        stage.Db.SaveProtectionUndo("folder-protection", 0);
        stage.Db.AppendAudit(new AuditRecord { Source = "BrokerClient", Action = nameof(BrokerActionId.DefenderQuickScan), Result = "Succeeded", Details = "The scan finished." });
        stage.Show(Scan());
        pages.AddRange(PageCrawler.Crawl(stage.SecurityPages, "security").Values);
        return pages;
    }).GetAwaiter().GetResult();

    [Fact]
    public void EveryPageThatSecurityLinksTo_IsThere()
    {
        _stage.Show(Scan());
        var pages = PageCrawler.Crawl(_stage.SecurityPages, "security");

        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Security).Tabs, tab => Assert.Contains($"security/{tab.Key}", pages.Keys));
        Assert.True(pages.Count > 20, string.Join(", ", pages.Keys));
    }

    [Fact]
    public void BeforeAnyScan_NothingIsCalledSafe()
    {
        Assert.Equal("Not looked yet.", _stage.At("security").Lead);
        Assert.Equal("Not checked yet", _stage.At("security/holes").Title);
        Assert.NotEqual(PageIcon.Protected, _stage.At("security/antivirus").Icon);
    }

    [Fact]
    public void AnAppThatIsSwitchedOff_DoesNotCount_AndHasItsOwnPlace()
    {
        var scan = Scan();
        scan.SecurityPosture.StartupEntries.Add(new StartupEntry { Name = "Old tool", Command = "old.exe", Location = "Startup folder", IsAuthenticodeSigned = false, IsSwitchedOff = true });
        _stage.Show(scan);
        var page = _stage.At("security/start");

        Assert.Equal("4 programs start by themselves", page.Title);
        Assert.Equal("4", _stage.At("security").Row(TabNames.StartsWithWindows)!.Value);
        Assert.Equal("Old tool", Assert.Single(page.Groups.Single(g => g.Heading == "Switched off").Visible).Title);
        Assert.Equal("1 without a signature of the maker.", page.Lead);
        Assert.Equal("Switched off", _stage.Open("security/start", "Old tool").Row("Now")!.Value);
    }

    [Fact]
    public void Protection_IsNeverCalledOn_WhileSomethingIsUnknown()
    {
        var scan = Scan();
        scan.SecurityPosture.Checks = [Check("uac", "UAC", HealthStatus.Healthy, "Fine."), Check("tpm", "TPM", HealthStatus.Unknown, "Hidden.")];
        _stage.Show(scan);

        Assert.Equal("1 not known", _stage.At("security").Row(TabNames.WindowsProtection)!.Value);
        Assert.Equal("Unknown", _stage.At("security").Row(TabNames.Antivirus)!.Value);
        Assert.Equal("Not everything could be checked.", _stage.At("security").Lead);
    }

    [Fact]
    public async Task ASetting_IsFixedFromItsRow_AndWhatIsHiddenCanBeReadAsAdministrator()
    {
        _stage.Show(Scan());
        var page = _stage.At("security/windows");

        Assert.False(page.Row("Windows Firewall")!.Switch!.IsOn);
        await page.Row("Windows Firewall")!.Turn();
        Assert.True(page.Row("Old file sharing (SMBv1)")!.Switch!.IsOn); // safe is off
        await _stage.At("security/check/tpm").Buttons.Single().Command.ExecuteAsync(null);

        Assert.Equal([(BrokerActionId.EnableFirewallAllProfiles, null, null), (BrokerActionId.CollectPrivilegedHardwareProbe, null, null)], _stage.Changes);
    }

    /// <summary>The heading says the state of all its rows, so no row repeats it, and every heading has its sign.</summary>
    [Fact]
    public void EveryStateOfAProtection_HasItsSign_AndIsSaidOnce()
    {
        var scan = Scan();
        scan.SecurityPosture.Checks = [Check("uac", "UAC", HealthStatus.Healthy, "Fine."), Check("tpm", "TPM", HealthStatus.Unknown, "Hidden."), Check("bitlocker", "BitLocker", HealthStatus.AttentionRequired, "Off.")];
        _stage.Show(scan);
        var groups = _stage.At("security/windows").Groups;

        Assert.Equal([("Needs a look", Tone.Wait), ("Not known", Tone.Unknown), ("Fine", Tone.Good)], groups.Select(g => (g.Heading, g.Sign)));
        Assert.All(groups.SelectMany(g => g.Visible), r => Assert.Empty(r.Value));
    }

    [Fact]
    public async Task TurningOn_RemembersTheOldValue_AndUndoPutsItBack()
    {
        _stage.Show(Scan());
        var row = _stage.At("security/extra").Row(ProtectionCatalog.Find("autoplay")!.Title)!;
        await row.Turn();
        Assert.False(row.Switch!.IsOn); // it only stays on when the next scan says so

        var after = Scan();
        after.SecurityPosture.ExtraProtections[0] = new ExtraProtection { Id = "autoplay", IsOn = true, CurrentValue = 255 };
        _stage.Show(after);
        await _stage.At("security/extra/autoplay").Row(PageParts.TurnedOn)!.Turn();

        Assert.Equal([(BrokerActionId.ProtectionTurnOn, "autoplay", null), (BrokerActionId.ProtectionUndo, "autoplay", "145")], _stage.Changes);
        Assert.Null(_stage.Db.GetProtectionUndo("autoplay"));
    }

    [Fact]
    public void WhatIsOnByItself_HasNoSwitch_BecauseTheOldValueIsNotKnown()
    {
        var scan = Scan();
        scan.SecurityPosture.ExtraProtections = [new ExtraProtection { Id = "autoplay", IsOn = true, CurrentValue = 255 }, new ExtraProtection { Id = "network-protection" }];
        _stage.Show(scan);
        var page = _stage.At("security/extra");
        Assert.Equal((null, "On"), (page.Row(ProtectionCatalog.Find("autoplay")!.Title)!.Switch, page.Row(ProtectionCatalog.Find("autoplay")!.Title)!.Value));
        Assert.Equal((null, "Unknown"), (page.Row(ProtectionCatalog.Find("network-protection")!.Title)!.Switch, page.Row(ProtectionCatalog.Find("network-protection")!.Title)!.Value));
    }

    [Fact]
    public void EveryExtraProtection_HasATopic() => Assert.All(ProtectionCatalog.All, s => Assert.Equal(s.IsExtra, s.Topic.Length > 0));

    [Fact]
    public async Task AChangeThatDidNotHappen_LeavesNothingToUndo_AndAFailedUndoCanBeTriedAgain()
    {
        _stage.Show(Scan());
        _stage.ChangeWorks = false;
        await _stage.Security.TurnOnAsync("autoplay", 145);
        Assert.False(_stage.Security.CanUndo("autoplay"));

        _stage.Db.SaveProtectionUndo("autoplay", 145);
        await _stage.Security.UndoAsync("autoplay");
        Assert.True(_stage.Security.CanUndo("autoplay"));
    }

    [Fact]
    public async Task ANormalSetting_CanBeUndoneOnItsOwnPage()
    {
        _stage.Show(Scan());
        await _stage.At("security/check/protection.plain-passwords").Row(PageParts.TurnedOn)!.Turn();
        var fixedNow = Scan();
        var check = fixedNow.SecurityPosture.Checks.Single(c => c.ProtectionId is not null);
        (check.Status, check.SuggestedBrokerAction, check.CurrentValue) = (HealthStatus.Healthy, null, 0);
        _stage.Show(fixedNow);

        await _stage.At("security/check/protection.plain-passwords").Row(PageParts.TurnedOn)!.Turn();
        Assert.Equal((BrokerActionId.ProtectionUndo, "plain-passwords", "1"), _stage.Changes[^1]);
    }

    [Fact]
    public void HolesUsedInAttacks_ComeFirst_AndLeadToTheWaitingUpdate()
    {
        _stage.Show(Scan());
        var page = _stage.At("security/holes");
        Assert.Equal("Used in attacks", page.Groups[0].Heading);
        Assert.Equal("Example Browser", Assert.Single(page.Groups[0].Visible).Title);

        var hole = _stage.Open("security/holes", "Example Browser");
        Assert.Equal("updates/app/WinGet:Example.Browser", hole.Row("Example Browser")!.Path);
        Assert.DoesNotContain(hole.Groups, g => g.Heading == "What to do"); // the button does it
        hole.Button(ButtonNames.Update)!.Command.Execute(null);
        Assert.Equal("update Example.Browser", _stage.Did[^1]);
        Assert.Equal("2.0", hole.Row("Fixed in")!.Value);
        Assert.Equal(("Used in attacks", Tone.Bad), (hole.Row("CVE-2026-0003")!.Value, hole.Row("CVE-2026-0003")!.Tone));
        Assert.NotNull(hole.Row("CVE-2026-0002")!.Outside); // the public record about it
    }

    [Theory]
    [InlineData(8, 3, "Not checked yet")] // over a week old
    [InlineData(1, 0, "Not checked yet")] // nothing was compared
    [InlineData(1, 3, "No known vulnerability")]
    public void NoHoles_IsOnlySaid_WhenAppsWereComparedWithAFreshList(int days, int checkedApps, string title)
    {
        var scan = Scan();
        scan.SecurityPosture.AdvisoryMatches = [];
        scan.SecurityPosture.HoleCoverage = new HoleCoverage { ListGeneratedUtc = DateTimeOffset.UtcNow.AddDays(-days), AppsTotal = 3, AppsChecked = checkedApps };
        _stage.Show(scan);

        Assert.Equal(title, _stage.At("security/holes").Title);
        Assert.Equal(title == "No known vulnerability" ? "None known" : "Not fully checked", _stage.At("security").Row(TabNames.KnownHoles)!.Value);
    }

    [Fact]
    public void AnUnreadList_IsUnknown_NotEmpty()
    {
        var scan = Scan();
        scan.SecurityPosture.BrowserExtensions = [];
        scan.Coverage = PcPagesTests.Unread("security.extensions");
        _stage.Show(scan);

        Assert.Equal("Unknown", _stage.At("security").Row(TabNames.BrowserAddOns)!.Value);
        Assert.Contains("could not be", _stage.At("security/addons").Groups[0].Visible.First().Title, StringComparison.Ordinal);
    }

    [Fact]
    public void AProgramOnAnotherComputer_IsNotOpened()
    {
        if (!OperatingSystem.IsWindows()) return;

        _stage.Security.OpenFolderOf(@"\\server\share\tool.exe");

        Assert.Contains("on another computer", Assert.Single(_stage.Did), StringComparison.Ordinal);
    }

    [Fact]
    public void WhatStarts_IsOneLineForEachMaker()
    {
        var scan = Scan();
        scan.SecurityPosture.StartupEntries =
        [
            new StartupEntry { Name = "PaperAutoLaunch_0123456789ABCDEF0123456789ABCDEF", Command = "a.exe", Location = "Current user", Publisher = "Paper Inc.", IsAuthenticodeSigned = true },
            new StartupEntry { Name = "Single", Command = "b.exe", Location = "Current user", Publisher = "Alone Ltd.", IsAuthenticodeSigned = true }, new StartupEntry { Name = "Nameless", Command = "c.exe", Location = "Current user" }
        ];
        scan.SecurityPosture.ThirdPartyServices = [new ServiceSecurityEntry { ServiceName = "paper", DisplayName = "Paper Updater (paper)", Publisher = "PAPER INC", IsAuthenticodeSigned = true }];
        scan.SecurityPosture.ScheduledTasks = [];
        _stage.Show(scan);
        var page = _stage.At("security/start");

        Assert.Equal(["Paper", "Single"], page.Groups[0].Visible.Select(r => r.Title)); // one program needs no line above it
        Assert.Equal("2 programs", page.Row("Paper")!.Value);
        Assert.Equal("Nameless", Assert.Single(page.Groups.Single(g => g.Heading == "Maker unknown").Visible).Title);
        var maker = _stage.Open("security/start", "Paper");
        Assert.Equal(Opening.Here, maker.Opening);
        Assert.Equal(["Apps: Paper Auto Launch", "Services: Paper Updater"], maker.Groups.Select(g => $"{g.Heading}: {string.Join(", ", g.Visible.Select(r => r.Title))}"));
    }

    [Fact]
    public void Search_LooksThroughAppsServicesAndTasks()
    {
        _stage.Show(Scan());
        _stage.At("security/start").Search!.Text = "service";
        Assert.Equal(["Example Service"], _stage.At("security/start").Groups.SelectMany(g => g.Visible).Select(r => r.Title));
        _stage.At("security/start").Search!.Text = "nothing like this";
        Assert.Equal("Nothing has this name.", _stage.At("security/start").Groups.Single().Visible.Single().Title);
    }

    [Fact]
    public void TechnicalDetails_AreLeftOut_WhenNotWanted()
    {
        _stage.Show(Scan());
        Assert.Contains(_stage.At("security/check/uac").Groups, g => g.Heading == "Technical details");
        _stage.ShowsTechnicalDetails = false;
        Assert.DoesNotContain(PageCrawler.Crawl(_stage.SecurityPages, "security").Values.SelectMany(p => p.Groups), g => g.Heading == "Technical details");
    }

    [Fact]
    public void TheLastMalwareScan_IsReadFromTheRecord()
    {
        _stage.Db.AppendAudit(new AuditRecord { Source = "BrokerClient", Action = nameof(BrokerActionId.DefenderQuickScan), Result = "Failed", Details = "Defender did not finish the scan." });
        _stage.Show(Scan());
        Assert.Contains(_stage.At("security/antivirus").Groups.SelectMany(g => g.Visible), r => r.Title == "Defender did not finish the scan.");
    }
}
