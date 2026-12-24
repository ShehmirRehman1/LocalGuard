using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Updates.</summary>
public sealed class UpdatesPagesTests : IDisposable
{
    private const string Quiet = "WinGet:quiet";
    private readonly Stage _stage = new();

    public void Dispose() => _stage.Dispose();

    /// <summary>The pages with everything around them, on a made-up PC.</summary>
    internal sealed class Stage : IDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("lg-updates-").FullName;
        public List<string> Did { get; } = [];
        public ActionConfirmationSpec? Asked { get; private set; }
        public bool Agrees { get; set; }
        public RunningWork? Work { get; set; }
        public LocalGuardDb Db { get; }
        public UpdatesViewModel Updates { get; }
        public ScheduleViewModel Schedule { get; }
        public UpdatesPages Pages { get; }

        public Stage()
        {
            Db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
            Db.SetUpdateWaitDays(0);
            Task Do(string what)
            {
                Did.Add(what);
                return Task.CompletedTask;
            }

            var shell = new Shell
            {
                Confirm = spec => { Asked = spec; return Task.FromResult(Agrees); }, LookOnline = () => Do("online"), Stop = () => Did.Add("stop"), Work = () => Work, OpenPage = path => Did.Add(path),
                Notify = (text, _) => Did.Add(text), RunAsAdmin = (action, _, _) => { Did.Add($"{action}"); return Task.FromResult(true); }
            };
            var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
            Updates = new UpdatesViewModel(new MaintenanceExecutionService(new AppTestEnv.StubBrokerClient(), registry, Db, freeSystemDriveGb: () => 100), Db, shell,
                new UpdateHelpers { GoBack = r => { Did.Add($"back {r.PackageId}"); return Task.FromResult((true, "It is back.")); } })
            {
                ReadWhatsNew = (update, _) => Task.FromResult(update.Id == "quiet" ? new WhatsNew("Faster.\nNicer.", "https://example.com/new") : new WhatsNew(null, null, "WinGet did not answer."))
            };
            Schedule = new ScheduleViewModel(Db, new LocalNotificationService(show: (_, _, _) => Task.FromResult((true, "Shown."))), shell);
            Pages = new UpdatesPages(Updates, Schedule, new AppPictures((_, _) => null), shell, [new UpdateSource("WinGet", "WinGet"), new UpdateSource("npm", "npm")]);
        }

        public void Show(DeviceScanSnapshot scan)
        {
            Updates.UpdateFromSnapshot(scan);
            Schedule.UpdateFromSnapshot(scan);
        }

        public Page At(string path) => Pages.Build(path)!;

        public void Dispose()
        {
            Updates.Dispose();
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(_dir, recursive: true);
        }
    }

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
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                PendingUpdates = [Update("attacked"), Update("quiet"), Update("calm"), Update("tool", "npm"), Update("other", "npm"), failing, Update("pinned"), Update("photos", "MicrosoftStore"), Update("sound", UpdateHoldRules.DriverSource), Update("KB1", "WindowsUpdate"), fresh],
                FromMakers = [new MakerUpdate { Name = "Atlas", Publisher = "Atlas Ltd", InstalledVersion = "1.0", NewVersion = "1.1", Page = "https://example.com/atlas", Url = "https://example.com/atlas.exe", FirstSeen = new DateOnly(2026, 12, 1) }],
                Uncovered = [new UncoveredApp { Name = "Editor", Version = "1.0", Reason = UncoveredReason.NewerExists, OfferedVersion = "2.0" }, new UncoveredApp { Name = "Scanner", Version = "1.0", Publisher = "Scan Ltd" }],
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
        using var stage = new Stage();
        List<Page> pages = [stage.At("updates")];
        stage.Show(Busy(stage.Db));
        pages.AddRange(PageCrawler.Crawl(stage.Pages, "updates").Values);
        stage.Schedule.Want(installs: true, wanted: false);
        pages.Add(stage.At("updates/auto"));
        stage.At("updates/apps").Button(ButtonNames.Select)!.Command.Execute(null);
        ((TickRow)stage.At("updates/apps").Groups[0].Visible.First()).IsTicked = true;
        pages.Add(stage.At("updates/apps"));
        return pages;
    }

    [Fact]
    public void EveryPageThatUpdatesLinksTo_IsThere()
    {
        _stage.Show(Busy(_stage.Db));
        var pages = PageCrawler.Crawl(_stage.Pages, "updates");

        Assert.True(pages.Count > 25, string.Join(", ", pages.Keys));
        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Updates).Tabs, tab => Assert.Contains($"updates/{tab.Key}", pages.Keys));
        Assert.All(pages.Where(p => p.Value.IsOne), p => Assert.True(p.Value.HasButtons || p.Value.Groups.Count > 0, p.Key));
    }

    [Fact]
    public void TheHub_PutsWhatIsUrgentOnTop_AndGroupsTheRest()
    {
        _stage.Show(Busy(_stage.Db));
        var hub = _stage.At("updates");

        Assert.Equal("7 updates", hub.Title);
        Assert.Equal(["Crash since their update", "Fix now", "Can wait", ""], hub.Groups.Select(g => g.Heading));
        Assert.Equal("Attacked", Assert.Single(hub.Groups[1].Visible).Title);
        Assert.Equal(["Apps", "Microsoft Store", "Windows", "Drivers", "For developers"], hub.Groups[2].Visible.Select(r => r.Title));
        Assert.Equal(("3", "1 optional", "2"), (((Row)hub.Groups[2].Visible.First()).Value, hub.Row("Drivers")!.Value, hub.Row("For developers")!.Value));
        Assert.Equal(("4", "On", "1", "1"), (hub.Row("Need you")!.Value, hub.Row("Automatic updates")!.Value, hub.Row("Apps with a rule")!.Value, hub.Row("Installed lately")!.Value));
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
        Assert.DoesNotContain("Pinned", _stage.Asked.Target, StringComparison.Ordinal);
        Assert.False(_stage.Updates.IsRunning);
    }

    [Fact]
    public async Task OnlyTickedUpdates_AreInstalled()
    {
        _stage.Show(Busy(_stage.Db));
        _stage.At("updates/apps").Button(ButtonNames.Select)!.Command.Execute(null);
        Assert.DoesNotContain(_stage.At("updates/apps").Buttons, b => b.Text.StartsWith(ButtonNames.UpdateSelected, StringComparison.Ordinal));

        foreach (var name in new[] { "Quiet", "Calm" }) ((TickRow)_stage.At("updates/apps").Row(name)!).IsTicked = true;
        await _stage.At("updates/apps").Buttons.Single(b => b.Text == "Update Selected (2)").Command.ExecuteAsync(null);

        Assert.Equal(("Update 2 apps?", "Calm, Quiet"), (_stage.Asked!.Title, _stage.Asked.Target));
        Assert.DoesNotContain(_stage.At("updates/apps").Groups[0].Visible, r => r is TickRow);
    }

    [Fact]
    public void ARule_IsChosenOnTheAppsPage_AndTakenBackUnderRules()
    {
        _stage.Show(Busy(_stage.Db));
        var choice = Assert.IsType<ChoiceRow>(_stage.At($"updates/app/{Quiet}").Row(ButtonNames.UpdateThisApp));
        Assert.Equal(["As usual", "Skip 2.0", "Stay at 1.0", "Never"], choice.Options);
        Assert.Equal("As usual", choice.Chosen);

        choice.Chosen = "Skip 2.0";
        Assert.Equal("Skipped", _stage.At("updates/apps").Row("Quiet")!.Value);
        Assert.Contains("You skipped version 2.0", _stage.At($"updates/app/{Quiet}").Lead, StringComparison.Ordinal);

        ((ChoiceRow)_stage.At($"updates/app/{Quiet}").Row(ButtonNames.UpdateThisApp)!).Chosen = "Never";
        Assert.Equal(["quiet"], _stage.Db.GetExcludedPackageIds());
        Assert.Empty(_stage.Db.GetSkippedVersions()); // one app has one rule

        _stage.At("updates/rules").Row("quiet")!.Button!.Command.Execute(null);
        Assert.Empty(_stage.Db.GetExcludedPackageIds());
        Assert.Equal("2.0", _stage.At("updates/apps").Row("Quiet")!.Value);
    }

    [Fact]
    public void ASourceThatIsTurnedOff_HoldsItsUpdatesBack()
    {
        _stage.Show(Busy(_stage.Db));
        ((SwitchRow)_stage.At("updates/sources").Row("npm")!).IsOn = false;

        Assert.Contains("turned off updates from npm", _stage.At("updates/app/npm:tool").Lead, StringComparison.Ordinal);
        Assert.Equal("All but 1", _stage.At("updates/options").Row(TabNames.UpdateSources)!.Value);
        Assert.Equal("2 held back", _stage.At("updates").Row("For developers")!.Value);
    }

    [Fact]
    public async Task WhatNeedsThePerson_HasAWayForward()
    {
        _stage.Show(Busy(_stage.Db));
        var page = _stage.At("updates/you");

        Assert.Equal("4 updates need you", page.Title);
        Assert.Equal(ButtonNames.UpdateFromMaker, page.Row("Atlas")!.Button!.Text);
        Assert.Equal("1.0 → 2.0", page.Row("Editor")!.Value);
        Assert.Contains(page.Groups.Single(g => g.Heading == "Not watched").Visible, r => r.Title.StartsWith("Scanner 1.0, by Scan Ltd.", StringComparison.Ordinal));
        await page.Row("Failing")!.Button!.Command.ExecuteAsync(null);
        Assert.Equal("Update Failing?", _stage.Asked!.Title);
    }

    [Fact]
    public async Task AnOldVersion_ComesBackAfterAQuestion()
    {
        _stage.Show(Busy(_stage.Db));
        var id = _stage.Updates.History.Single().Id;
        await _stage.At($"updates/back/{id}").Button(ButtonNames.GoBack)!.Command.ExecuteAsync(null);
        Assert.DoesNotContain("back papyrus", _stage.Did);

        _stage.Agrees = true;
        await _stage.At("updates/crash/0").Button(ButtonNames.GoBack)!.Command.ExecuteAsync(null);
        Assert.Contains("back papyrus", _stage.Did);
        Assert.Contains("It is back.", _stage.Did);
    }

    [Fact]
    public async Task TheMakersNotes_AreReadWhenTheirPageOpens()
    {
        _stage.Show(Busy(_stage.Db));
        _stage.At($"updates/new/{Quiet}");
        await Task.Yield();

        Assert.Equal(["Faster.", "Nicer."], _stage.At($"updates/new/{Quiet}").Groups[0].Visible.Select(r => r.Title));
        _stage.At("updates/new/WinGet:calm");
        var failed = _stage.At("updates/new/WinGet:calm");
        Assert.Equal(("WinGet did not answer.", ButtonNames.TryAgain), (failed.Lead, failed.Buttons[0].Text));
    }

    [Fact]
    public void WhileSomethingRuns_ThereIsOnlyStop()
    {
        _stage.Show(Busy(_stage.Db));
        _stage.Work = new RunningWork("Updating 2 of 7, Quiet…", CanStop: true);

        var hub = _stage.At("updates");
        Assert.Equal(("Updating 2 of 7, Quiet…", "Stop"), (hub.Lead, Assert.Single(hub.Buttons).Text));
        Assert.Null(((Row)hub.Groups[1].Visible.First()).Button);
        Assert.DoesNotContain(new[] { "updates/windows", $"updates/app/{Quiet}" }.SelectMany(p => _stage.At(p).Buttons), b => b.Text != "Stop");
    }

    [Fact]
    public void TheOptions_AreSaved()
    {
        foreach (var row in _stage.At("updates/options").Groups.SelectMany(g => g.Visible).OfType<SwitchRow>()) row.IsOn = !row.IsOn;

        Assert.Equal((false, true, false, true, true), (_stage.Db.GetRestorePointFirst(), _stage.Db.GetCloseOpenAppsForUpdates(), _stage.Db.GetGoBackWhenBroken(), _stage.Db.GetOpenToTestAfterUpdates(), _stage.Db.GetCleanUpAfterUpdates()));
        Assert.Equal((false, false, true), (_stage.Db.GetPlannedScansLookOnline(), _stage.Db.GetTellAfterPlannedRuns(), _stage.Db.GetAllowScheduledUpdatesOnMetered()));
    }

    [Fact]
    public async Task WindowsItself_CanAlwaysBeUpdated()
    {
        _stage.Show(new DeviceScanSnapshot());
        var page = _stage.At("updates/windows");
        await page.Row("All Windows updates")!.Button!.Command.ExecuteAsync(null);
        await page.Row("Linux part of Windows")!.Button!.Command.ExecuteAsync(null);
        Assert.Equal(["WindowsUpdateInstall", "WslUpdate"], _stage.Did);
    }

    [Theory]
    [InlineData("WinGet", "Apps")]
    [InlineData("MicrosoftStore", "Microsoft Store")]
    [InlineData("WindowsUpdate", "Windows")]
    [InlineData("WindowsDriver", "Drivers")]
    [InlineData("npm", "For developers")]
    [InlineData("something new", "For developers")]
    public void EverySource_HasAGroup(string source, string group) => Assert.Equal(group, UpdateGroup.Of(Update("x", source)).Name);
}
