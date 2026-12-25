using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Updates.</summary>
public sealed class UpdatesPagesTests : IDisposable
{
    private const string Quiet = "WinGet:quiet";
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static PendingUpdateItem Update(string id, string source = "WinGet") => new()
    {
        Name = char.ToUpperInvariant(id[0]) + id[1..], Id = id, Source = source, CurrentVersion = "1.0", AvailableVersion = "2.0", PageUrl = "https://example.com",
        SuggestedBrokerAction = source == UpdateHoldRules.DriverSource ? BrokerActionId.WindowsDriverInstall : null
    };

    /// <summary>One of everything that can be under Updates.</summary>
    internal static DeviceScanSnapshot Busy(LocalGuardDb db)
    {
        var failing = Update("failing");
        for (var i = 0; i < 3; i++) db.RecordUpdateFailure(failing, "Installer broke", DateTimeOffset.UtcNow.AddDays(-9));
        db.PinPackage(new PinnedPackageRecord { Source = "WinGet", PackageId = "pinned", PinnedVersion = "1.0" });
        db.AppendRollbackRecord(new PackageRollbackRecord { Source = "WinGet", PackageId = "papyrus", PackageName = "Papyrus", PreviousVersion = "1.0", NewVersion = "2.0" });
        var fresh = Update("fresh");
        fresh.FreshInstallVersion = fresh.AvailableVersion;
        return new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory { WslDistros = [new WslDistroInfo { Name = "Ubuntu" }] },
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                PendingUpdates = [Update("attacked"), Update("quiet"), Update("calm"), Update("tool", "npm"), Update("other", "npm"), failing, Update("pinned"), Update("photos", "MicrosoftStore"), Update("sound", UpdateHoldRules.DriverSource), Update("KB1", "WindowsUpdate"), fresh],
                FromMakers = [new MakerUpdate { Name = "Atlas", Publisher = "Atlas Ltd", InstalledVersion = "1.0", NewVersion = "1.1", Page = "https://example.com/atlas", Url = "https://example.com/atlas.exe", FirstSeen = new DateOnly(2026, 12, 1) }],
                Uncovered = [new UncoveredApp { Name = "Editor", Version = "1.0", Reason = UncoveredReason.NewerExists, OfferedVersion = "2.0" }, new UncoveredApp { Name = "Scanner", Version = "1.0" }],
                CrashingSinceUpdate = [new UpdateTrouble { Name = "Papyrus", Source = "WinGet", PreviousVersion = "1.0", NewVersion = "2.0", Crashes = 4, UpdatedUtc = DateTimeOffset.UtcNow.AddDays(-2), LastCrashUtc = DateTimeOffset.UtcNow }]
            },
            SecurityPosture = new SecurityPosture { AdvisoryMatches = [new VulnerabilityAdvisoryMatch { AdvisoryId = "CVE-2026-1", ProductName = "Attacked", PackageId = "attacked", Confidence = AdvisoryConfidence.High, Severity = FindingSeverity.High, ExploitedCveIds = ["CVE-2026-1"], Summary = "Attackers can run programs." }] },
            RecoveryInfo = new RecoveryInfo { PlannedRuns = [new PlannedRun(false, DayOfWeek.Sunday, "10:00"), new PlannedRun(true, null, "12:00")] },
            Coverage = new ScanCoverage { Checks = [new CheckRecord { Id = ScanCheckCatalog.UpdatePrefix + "WinGet", Title = "WinGet", Outcome = CheckOutcome.Ok }] }
        };
    }

    /// <summary>Every page in every state, for the test of the guide.</summary>
    internal static IEnumerable<Page> EveryPage()
    {
        using var stage = new PageStage();
        List<Page> pages = [stage.At("updates")];
        stage.Show(Busy(stage.Db));
        pages.AddRange(PageCrawler.Crawl(stage.UpdatesPages, "updates").Values);
        stage.At("updates/winget").Button(ButtonNames.Select)!.Command.Execute(null);
        ((TickRow)stage.At("updates/winget").Groups[0].Visible.First()).IsTicked = true;
        pages.Add(stage.At("updates/winget"));
        return pages;
    }

    [Fact]
    public void EveryPageThatUpdatesLinksTo_IsThere()
    {
        _stage.Show(Busy(_stage.Db));
        var pages = PageCrawler.Crawl(_stage.UpdatesPages, "updates");

        Assert.True(pages.Count > 15, string.Join(", ", pages.Keys));
        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Updates).Tabs, tab => Assert.Contains($"updates/{tab.Key}", pages.Keys));
        Assert.All(pages.Where(p => p.Value.IsOne), p => Assert.True(p.Value.HasButtons || p.Value.Groups.Count > 0, p.Key));
    }

    [Fact]
    public void TheHub_PutsWhatIsUrgentOnTop_AndGroupsTheRest()
    {
        _stage.Show(Busy(_stage.Db));
        var hub = _stage.At("updates");

        Assert.Equal("7 updates", hub.Title);
        Assert.Equal(["Crash since their update", "Fix now", "Can wait", "", "From their makers", "Failed", "Uninstall and install again", "Update them yourself"], hub.Groups.Select(g => g.Heading));
        Assert.Equal("Attacked", Assert.Single(hub.Groups[1].Visible).Title);
        Assert.Equal(["Microsoft Store", "npm", "Windows", "WinGet"], hub.Groups[2].Visible.Select(r => r.Title)); // the sources this PC really has
        Assert.Equal("Drivers", Assert.Single(hub.Groups[3].Visible).Title);
        Assert.Equal(("3", "1 optional", "2"), (hub.Row("WinGet")!.Value, hub.Row("Drivers")!.Value, hub.Row("npm")!.Value));
        Assert.Equal([ButtonNames.LookAgain, ButtonNames.UpdateAll], hub.Buttons.Select(b => b.Text));
    }

    [Theory]
    [InlineData(false, false, "Not looked yet")]
    [InlineData(true, false, "Everything is up to date")]
    [InlineData(true, true, "Nothing to install")]
    public void UpToDate_IsOnlySaidWhenEverySourceAnswered(bool online, bool failed, string title)
    {
        _stage.Show(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = online, FailedChecks = failed ? ["WinGet"] : [] } });
        var hub = _stage.At("updates");

        Assert.Equal(title, hub.Title);
        Assert.Equal(failed, hub.Lead.Contains("No answer from WinGet", StringComparison.Ordinal));
        Assert.Equal(online ? ButtonNames.LookAgain : ButtonNames.LookForUpdates, hub.Buttons[0].Text);
    }

    [Fact]
    public async Task UpdateAll_AsksOnceAndLeavesWhatIsHeldBack()
    {
        _stage.Show(Busy(_stage.Db));
        await _stage.At("updates").Button(ButtonNames.UpdateAll)!.Command.ExecuteAsync(null);

        Assert.Equal("Update 7 apps?", _stage.Asked!.Title);
        Assert.DoesNotContain(_stage.Asked.Lists[0].Things, t => t.Name.Contains("Pinned", StringComparison.Ordinal));
        Assert.Equal(7, _stage.Asked.Lists[0].Things.Count);
        Assert.False(_stage.Updates.IsRunning);
    }

    [Fact]
    public async Task OnlyTickedUpdates_AreInstalled()
    {
        _stage.Show(Busy(_stage.Db));
        _stage.At("updates/winget").Button(ButtonNames.Select)!.Command.Execute(null);
        Assert.DoesNotContain(_stage.At("updates/winget").Buttons, b => b.Text.StartsWith(ButtonNames.UpdateSelected, StringComparison.Ordinal));

        foreach (var name in new[] { "Quiet", "Calm" }) ((TickRow)_stage.At("updates/winget").Row(name)!).IsTicked = true;
        await _stage.At("updates/winget").Buttons.Single(b => b.Text == "Update Selected (2)").Command.ExecuteAsync(null);

        Assert.Equal("Update 2 apps?", _stage.Asked!.Title);
        Assert.Equal(["Calm", "Quiet"], _stage.Asked.Lists.Single().Things.Select(t => t.Name));
        Assert.DoesNotContain(_stage.At("updates/winget").Groups[0].Visible, r => r is TickRow);
    }

    [Fact]
    public void ARule_IsChosenOnTheAppsPage_AndTakenBackInTheSettings()
    {
        _stage.Show(Busy(_stage.Db));
        var choice = Assert.IsType<ChoiceRow>(_stage.At($"updates/app/{Quiet}").Row(ButtonNames.UpdateThisApp));
        Assert.Equal(["As usual", "Skip 2.0", "Stay at 1.0", "Never"], choice.Options);
        Assert.Equal("As usual", choice.Chosen);

        choice.Chosen = "Skip 2.0";
        Assert.Null(_stage.At("updates/winget").Row("Quiet"));
        Assert.NotNull(_stage.Open("updates/winget", "You skipped this version").Row("Quiet"));
        Assert.Contains("You skipped version 2.0", _stage.At($"updates/app/{Quiet}").Lead, StringComparison.Ordinal);

        ((ChoiceRow)_stage.At($"updates/app/{Quiet}").Row(ButtonNames.UpdateThisApp)!).Chosen = "Never";
        Assert.Equal(["quiet"], _stage.Db.GetExcludedPackageIds());
        Assert.Empty(_stage.Db.GetSkippedVersions()); // one app has one rule

        Assert.Equal(PageKind.One, _stage.At("settings/rules").Kind); // unfolds below its row
        _stage.At("settings/rules").Row("quiet")!.Button!.Command.Execute(null);
        Assert.Empty(_stage.Db.GetExcludedPackageIds());
        Assert.Equal("1.0 → 2.0", _stage.At("updates/winget").Row("Quiet")!.Value);
    }

    [Fact]
    public void ASourceThatIsTurnedOff_HoldsItsUpdatesBack()
    {
        _stage.Show(Busy(_stage.Db));
        ((SwitchRow)_stage.At("settings/sources").Row("npm")!).IsOn = false;

        Assert.Contains("turned off updates from npm", _stage.At("updates/app/npm:tool").Lead, StringComparison.Ordinal);
        Assert.Equal("All but 1", _stage.At("settings").Row(TabNames.UpdateSources)!.Value);
        Assert.Equal("2 held back", _stage.At("updates").Row("npm")!.Value);
    }

    [Fact]
    public async Task WhatNeedsThePerson_IsRightOnTheFirstPage()
    {
        _stage.Show(Busy(_stage.Db));
        var page = _stage.At("updates");

        Assert.Equal(ButtonNames.UpdateFromMaker, page.Row("Atlas")!.Button!.Text);
        Assert.Equal("1.0 → 2.0", page.Row("Editor")!.Value);
        Assert.Null(page.Row("Scanner")); // nobody can do anything about it here
        Assert.Contains(_stage.Open("apps", "Apps that no source updates").Groups.Single(g => g.Heading == "Not watched").Visible, r => r is { Title: "Scanner", Value: "1.0" });
        await page.Row("Failing")!.Button!.Command.ExecuteAsync(null);
        Assert.Equal("Update Failing?", _stage.Asked!.Title);
    }

    [Fact]
    public void WhatIsHeldBack_IsOneLineForEachReason()
    {
        var scan = Busy(_stage.Db);
        scan.Updates.PendingUpdates.AddRange([Update("held"), Update("kept")]);
        foreach (var id in new[] { "held", "kept" }) _stage.Db.PinPackage(new PinnedPackageRecord { Source = "WinGet", PackageId = id, PinnedVersion = "1.0" });
        _stage.Show(scan);
        var held = _stage.At("updates/winget").Groups.Single(g => g.Heading == "Held back");

        var reason = Assert.IsType<Row>(Assert.Single(held.Visible)); // what failed is on the first page
        Assert.Equal(("You chose to stay at a version", "3 updates"), (reason.Title, reason.Value));
        var inside = _stage.At(reason.Path!);
        Assert.Equal((Opening.Here, "Held,Kept,Pinned"), (inside.Opening, string.Join(",", inside.Groups.SelectMany(g => g.Visible).Select(r => r.Title).Order(StringComparer.Ordinal))));
    }

    [Fact]
    public void ChoicesAboutUpdates_AreOnlyInTheSettings()
    {
        _stage.Show(Busy(_stage.Db));
        var updates = PageCrawler.Crawl(_stage.UpdatesPages, "updates").Values.SelectMany(p => p.Groups).SelectMany(g => g.Visible).ToList();
        Assert.DoesNotContain(updates, r => r is SwitchRow || r.Title is TabNames.Automatic or TabNames.UpdateSources or TabNames.Rules);

        var settings = _stage.At("settings");
        Assert.Equal(("On", "All", "1"), (settings.Row(TabNames.Automatic)!.Value, settings.Row(TabNames.UpdateSources)!.Value, settings.Row(TabNames.Rules)!.Value));
    }

    [Fact]
    public void WithoutARuleOrAnUpdatedApp_NothingLeadsToAnEmptyList()
    {
        _stage.Show(new DeviceScanSnapshot());
        Assert.Null(_stage.At("settings").Row(TabNames.Rules));
        Assert.False(_stage.At("activity").Row("Updated apps")!.CanOpen);
    }

    [Fact]
    public async Task AnOldVersion_ComesBackAfterAQuestion()
    {
        _stage.Show(Busy(_stage.Db));
        var id = _stage.Updates.History.Single().Id;
        await _stage.At($"activity/back/{id}").Button(ButtonNames.GoBack)!.Command.ExecuteAsync(null);
        Assert.DoesNotContain("back papyrus", _stage.Did);

        _stage.Agrees = true;
        await _stage.At(_stage.At("updates").Groups.Single(g => g.Heading == "Crash since their update").Visible.OfType<Row>().Single().Path!).Button(ButtonNames.GoBack)!.Command.ExecuteAsync(null);
        Assert.Contains("back papyrus", _stage.Did);
        Assert.Contains("It is back.", _stage.Did);
    }

    [Fact]
    public async Task TheMakersNotes_AreOnlyAskedFor_WhenSomebodyOpensTheUpdate()
    {
        _stage.Show(Busy(_stage.Db));
        var asked = 0;
        var read = _stage.Updates.ReadWhatsNew;
        _stage.Updates.ReadWhatsNew = (update, ct) => { asked++; return read(update, ct); };
        _stage.At($"updates/app/{Quiet}"); // a page is also built to draw its row
        Assert.Equal(0, asked);

        _stage.UpdatesPages.Opened($"updates/app/{Quiet}");
        await Task.Yield();
        Assert.Equal(["Faster.", "Nicer.", ButtonNames.OpenMakersPage], NewsOf(Quiet).Select(r => r.Title));

        _stage.UpdatesPages.Opened("updates/app/WinGet:calm");
        await Task.Yield();
        Assert.Equal(("WinGet did not answer.", ButtonNames.TryAgain), (NewsOf("WinGet:calm")[0].Title, NewsOf("WinGet:calm")[0].Button?.Text));
        Assert.Equal(2, asked);

        List<Row> NewsOf(string key) => [.. _stage.At($"updates/app/{key}").Groups.Single(g => g.Heading == ButtonNames.ShowWhatsNew).Visible];
    }

    [Fact]
    public void WhileSomethingRuns_NoButtonWorks_AndNoPageJumps()
    {
        _stage.Show(Busy(_stage.Db));
        var before = _stage.At("updates");
        _stage.Work = new RunningWork("Updating 2 of 7, Quiet…", CanStop: true);

        var hub = _stage.At("updates");
        Assert.Equal((before.Title, before.Lead, before.Buttons.Count), (hub.Title, hub.Lead, hub.Buttons.Count));
        Assert.DoesNotContain(new[] { "updates", "updates/windows", $"updates/app/{Quiet}" }.SelectMany(p => _stage.At(p).Buttons), b => b.Command.CanExecute(null));
    }

    [Fact]
    public void TheOptions_AreSaved()
    {
        foreach (var title in new[]
        {
            SettingNames.RestorePointFirst, SettingNames.CloseOpenApps, SettingNames.GoBackWhenBroken, SettingNames.OpenToTest, SettingNames.CleanAfterUpdates, SettingNames.ScheduleOnline, SettingNames.ScheduleAlert, SettingNames.MeteredInternet
        })
        {
            var row = new[] { "settings/each", "settings/auto" }.Select(p => _stage.At(p).Row(title)).OfType<SwitchRow>().Single();
            row.IsOn = !row.IsOn;
        }

        Assert.Equal((false, true, false, true, true), (_stage.Db.GetRestorePointFirst(), _stage.Db.GetCloseOpenAppsForUpdates(), _stage.Db.GetGoBackWhenBroken(), _stage.Db.GetOpenToTestAfterUpdates(), _stage.Db.GetCleanUpAfterUpdates()));
        Assert.Equal((false, false, true), (_stage.Db.GetPlannedScansLookOnline(), _stage.Db.GetTellAfterPlannedRuns(), _stage.Db.GetAllowScheduledUpdatesOnMetered()));
    }

    [Fact]
    public async Task WindowsItself_CanAlwaysBeUpdated()
    {
        _stage.Show(new DeviceScanSnapshot { SoftwareInventory = new SoftwareInventory { WslDistros = [new WslDistroInfo { Name = "Ubuntu" }] } });
        var page = _stage.At("updates/windows");
        await page.Row("All Windows updates")!.Button!.Command.ExecuteAsync(null);
        await page.Row("Linux part of Windows")!.Button!.Command.ExecuteAsync(null);
        Assert.Equal(["WindowsUpdateInstall", "WslUpdate"], _stage.Did);
    }

    [Theory]
    [InlineData("WinGet", "WinGet", "updates/winget")]
    [InlineData("chocolatey", "Chocolatey", "updates/chocolatey")]
    [InlineData("MicrosoftStore", "Microsoft Store", "updates/microsoftstore")]
    [InlineData("WindowsUpdate", "Windows", "updates/windows")]
    [InlineData("WSL:Ubuntu", "Windows", "updates/windows")]
    [InlineData("WindowsDriver", "Drivers", "updates/drivers")]
    [InlineData("something new", "something new", "updates/something new")]
    public void EverySource_HasItsOwnList(string source, string name, string path)
    {
        var group = UpdateGroup.Of(Update("x", source));
        Assert.Equal((name, path), (group.Name, group.Place.Path));
    }
}
