using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Which updates LocalGuard holds back on its own: brand-new, repeatedly failing, unreadable, and drivers.</summary>
public sealed class SaferUpdatesTests : IDisposable
{
    private const string DriverId = "11111111-2222-3333-4444-555555555555";
    private static readonly DateTimeOffset Now = new(2026, 3, 10, 12, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-safer-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;

    public SaferUpdatesTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch { /* Cleanup */ }
    }

    // ---- Waiting before taking brand-new versions ----

    [Theory]
    [InlineData(1, PlanItemDisposition.WaitingForAge)]
    [InlineData(4, PlanItemDisposition.WillUpdate)]
    public void NewVersion_WaitsUntilItIsOldEnough(int daysOld, PlanItemDisposition expected)
    {
        var item = Update("alpha");
        item.ReleasedUtc = Now.AddDays(-daysOld);
        Assert.Equal(expected, Decide(item, new UpdateHoldRules(3, Now: Now)).Disposition);
    }

    [Fact]
    public void WaitingUpdate_SaysWhenItWasReleasedAndWhenItIsReady()
    {
        var item = Update("alpha");
        item.ReleasedUtc = Now.AddDays(-1);
        var reason = Decide(item, new UpdateHoldRules(3, Now: Now)).Reason;
        Assert.Contains("Mar 9", reason, StringComparison.Ordinal);
        Assert.Contains("Mar 12", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void ReleaseDay_IsThePublishersDay_InEveryTimeZone()
    {
        var item = Update("alpha");
        foreach (var hour in new[] { 0, 23 }) // one of these falls on another local day in any time zone but UTC
        {
            item.ReleasedUtc = new DateTimeOffset(2026, 3, 9, hour, 0, 0, TimeSpan.Zero);
            Assert.Contains("Released Mar 9.", Decide(item, new UpdateHoldRules(3, Now: Now)).Reason, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void WithoutAReleaseDate_TheDayLocalGuardFirstSawItCounts_AndItSaysSo()
    {
        var rules = new UpdateHoldRules(3, [Tracked("alpha", Now.AddDays(-1))], Now);
        var plan = Decide(Update("alpha"), rules);
        Assert.Equal(PlanItemDisposition.WaitingForAge, plan.Disposition);
        Assert.Contains("no release date", plan.Reason, StringComparison.Ordinal);

        var later = new UpdateHoldRules(3, [Tracked("alpha", Now.AddDays(-4))], Now);
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(Update("alpha"), later).Disposition);
    }

    [Fact]
    public void AReleaseDateInTheFuture_IsNotTrusted()
    {
        var item = Update("alpha");
        item.ReleasedUtc = Now.AddYears(5);
        var rules = new UpdateHoldRules(3, [Tracked("alpha", Now.AddDays(-4))], Now);
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(item, rules).Disposition);
    }

    [Theory]
    [InlineData(HoleFixState.UpdateClosesIt, PlanItemDisposition.WillUpdate)]
    [InlineData(HoleFixState.UpdateIsNotEnough, PlanItemDisposition.WillUpdate)]
    [InlineData(HoleFixState.NoUpdateFound, PlanItemDisposition.WaitingForAge)]
    public void AnUpdateThatClosesAKnownHole_NeverWaits(HoleFixState state, PlanItemDisposition expected)
    {
        var item = Update("alpha");
        item.ReleasedUtc = Now;
        var snapshot = Snapshot(item);
        snapshot.SecurityPosture.AdvisoryMatches.Add(new VulnerabilityAdvisoryMatch { ProductName = "Alpha App", PackageId = "alpha", FixState = state });
        var plan = UpdatePlanner.BuildPlan(snapshot, new UpdateChoices(), holds: new UpdateHoldRules(3, Now: Now));
        Assert.Equal(expected, plan.Items[0].Disposition);
    }

    [Theory]
    [InlineData("WindowsUpdate", DriverId)]
    [InlineData("WinGet", "Google.Chrome")]
    public void WindowsAndBrowserUpdates_NeverWait(string source, string id)
    {
        var item = Update(id, source);
        item.ReleasedUtc = Now;
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(item, new UpdateHoldRules(14, Now: Now)).Disposition);
    }

    [Fact]
    public void WaitingIsOnByDefault_AndCanBeTurnedOff()
    {
        Assert.Equal(3, _db.GetUpdateHoldRules().WaitDays);
        _db.SetUpdateWaitDays(0);
        Assert.Equal(0, _db.GetUpdateHoldRules().WaitDays);
        _db.SetSetting("updates.wait_days", "banana");
        Assert.Equal(3, _db.GetUpdateHoldRules().WaitDays);
    }

    [Fact]
    public void Tracking_KeepsTheFirstDay_AndStartsOverForANewerVersion()
    {
        _db.TrackUpdates([Update("alpha")], Now.AddDays(-5));
        _db.TrackUpdates([Update("alpha")], Now);
        Assert.Equal(Now.AddDays(-5), Assert.Single(_db.GetTrackedUpdates()).FirstSeenUtc);

        var newer = Update("alpha");
        newer.AvailableVersion = "1.2.0";
        _db.RecordUpdateFailure(Update("alpha"), "boom", Now);
        _db.TrackUpdates([newer], Now);
        var record = Assert.Single(_db.GetTrackedUpdates());
        Assert.Equal(Now, record.FirstSeenUtc);
        Assert.Equal(0, record.Failures);
    }

    [Fact]
    public void ReleaseDates_AreReadFromEachSource()
    {
        // WinGet translates its labels, so the date is found by its shape. Release notes come first and are ignored.
        const string german = "Gefunden 7-Zip [7zip.7zip]\nVersion: 26.06\nVersionshinweise:\n  Datum: 2020-01-01\nInstaller:\n  Veröffentlichungsdatum: 2026-03-07\n";
        Assert.Equal(new DateTimeOffset(2026, 3, 7, 0, 0, 0, TimeSpan.Zero), ReleaseDateLookup.ParseWinGetReleaseDate(german));
        Assert.Null(ReleaseDateLookup.ParseWinGetReleaseDate("Version: 26.06\n"));

        var expected = new DateTimeOffset(2026, 3, 7, 8, 9, 10, TimeSpan.Zero);
        Assert.Equal(expected, ReleaseDateLookup.ParsePublished("npm", """{"time":{"1.1.0":"2026-03-07T08:09:10Z","1.0.0":"2020-01-01T00:00:00Z"}}""", "1.1.0"));
        Assert.Equal(expected, ReleaseDateLookup.ParsePublished("pip", """{"urls":[{"upload_time_iso_8601":"2026-03-08T00:00:00Z"},{"upload_time_iso_8601":"2026-03-07T08:09:10Z"}]}""", "1.1.0"));
        Assert.Equal(expected, ReleaseDateLookup.ParsePublished("cargo", """{"version":{"created_at":"2026-03-07T08:09:10Z"}}""", "1.1.0"));
        Assert.Equal(expected, ReleaseDateLookup.ParsePublished("dotnet-tool", """{"published":"2026-03-07T08:09:10Z"}""", "1.1.0"));
        Assert.Null(ReleaseDateLookup.ParsePublished("npm", """{"time":{}}""", "1.1.0"));
        Assert.Null(ReleaseDateLookup.ParsePublished("npm", "<html>", "1.1.0"));
        Assert.Null(ReleaseDateLookup.ParsePublished("dotnet-tool", """{"published":"1900-01-01T00:00:00+00:00"}""", "1.1.0")); // NuGet's mark for unlisted
    }

    // ---- Updates that keep failing ----

    [Fact]
    public async Task UpdateThatKeepsFailing_IsHeldAfterThreeTries_UntilTheUserAllowsItAgain()
    {
        _db.SetUpdateWaitDays(0);
        var adapter = new FakeAdapter { Fail = true };
        for (var i = 0; i < 2; i++) await Service(adapter).ExecutePlanAsync(PlanFor(Update("alpha")), ct: TestContext.Current.CancellationToken);
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(Update("alpha"), _db.GetUpdateHoldRules()).Disposition);

        await Service(adapter).ExecutePlanAsync(PlanFor(Update("alpha")), ct: TestContext.Current.CancellationToken);

        var held = Decide(Update("alpha"), _db.GetUpdateHoldRules());
        Assert.Equal(PlanItemDisposition.KeepsFailing, held.Disposition);
        Assert.Contains("3 times", held.Reason, StringComparison.Ordinal);
        Assert.Contains("Installer broke", held.Reason, StringComparison.Ordinal);

        _db.ClearUpdateFailures("fake-manager", "alpha");
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(Update("alpha"), _db.GetUpdateHoldRules()).Disposition);
    }

    [Fact]
    public async Task ManagerClaimsSuccessButOldVersionStays_CountsAsAFailure()
    {
        var adapter = new FakeAdapter { Apply = false };
        for (var i = 0; i < 3; i++) await Service(adapter).ExecutePlanAsync(PlanFor(Update("alpha")), ct: TestContext.Current.CancellationToken);
        Assert.Equal(PlanItemDisposition.KeepsFailing, Decide(Update("alpha"), _db.GetUpdateHoldRules()).Disposition);
    }

    [Fact]
    public async Task AConfirmedUpdate_ClearsEarlierFailures()
    {
        _db.RecordUpdateFailure(Update("alpha"), "boom", Now);
        _db.RecordUpdateFailure(Update("alpha"), "boom", Now);
        await Service(new FakeAdapter()).ExecutePlanAsync(PlanFor(Update("alpha")), ct: TestContext.Current.CancellationToken);
        Assert.Equal(0, Assert.Single(_db.GetTrackedUpdates()).Failures);
    }

    [Fact]
    public void FailuresOfAnOlderVersion_DoNotHoldANewerOne()
    {
        for (var i = 0; i < 3; i++) _db.RecordUpdateFailure(Update("alpha"), "boom", DateTimeOffset.UtcNow.AddDays(-9));
        var newer = Update("alpha");
        newer.AvailableVersion = "1.2.0";
        Assert.Equal(PlanItemDisposition.WillUpdate, Decide(newer, _db.GetUpdateHoldRules()).Disposition);
    }

    // ---- Installed version cannot be read ----

    [Fact]
    public void AppWithUnknownInstalledVersion_IsListedButNotUpdatedAutomatically()
    {
        const string table = """
            Name        Id             Version Available Source
            ---------------------------------------------------
            Mystery App Example.Hidden Unknown 5.0       winget
            Known App   Example.Known  1.0     2.0       winget
            2 upgrades available.
            """;
        var items = WinGetAdapter.ParseUpgradeTable(table);
        Assert.Equal(2, items.Count);
        var plan = UpdatePlanner.BuildPlan(Snapshot([.. items]), new UpdateChoices());
        Assert.Equal(PlanItemDisposition.UnknownVersion, plan.Items.Single(i => i.Update.Id == "Example.Hidden").Disposition);
        Assert.Equal(PlanItemDisposition.WillUpdate, plan.Items.Single(i => i.Update.Id == "Example.Known").Disposition);
    }

    // ---- Scheduled runs on battery or metered internet ----

    [Theory]
    [InlineData(true, false, false, "battery")]
    [InlineData(false, true, false, "metered")]
    [InlineData(false, true, true, null)] // the user allowed metered internet
    [InlineData(false, false, false, null)]
    [InlineData(null, null, false, null)] // unknown must not block updates forever
    public void ScheduledRun_WaitsOnBatteryOrMeteredInternet(bool? onBattery, bool? metered, bool allowMetered, string? expected)
    {
        var reason = UnattendedRunGate.GetHoldReason(new PowerAndNetworkState(onBattery, metered), allowMetered);
        if (expected is null) Assert.Null(reason);
        else Assert.Contains(expected, reason, StringComparison.Ordinal);
    }

    [Fact]
    public void OnlyScheduledRunsCanBeHeld()
    {
        Assert.True(CliCommandParser.Parse(["--headless-update"]).Unattended);
        Assert.False(CliCommandParser.Parse(["update", "--yes"]).Unattended);
    }

    [Theory]
    [InlineData(0x0u, null)]
    [InlineData(0x1u, false)]
    [InlineData(0x2u, true)]
    [InlineData(0x4u, true)]
    [InlineData(0x40001u, true)] // unrestricted plan, but roaming
    public void NetworkCost_IsReadTheWayWindowsReportsIt(uint cost, bool? expected) =>
        Assert.Equal(expected, PowerAndNetworkReader.IsMetered(cost));

    // ---- Drivers ----

    [Fact]
    public void DriverUpdate_IsNeverInstalledUnlessTheUserTicksIt()
    {
        using var vm = ViewModel(new FakeAdapter());
        vm.UpdateFromSnapshot(Snapshot(Driver(), Update("alpha")));

        var row = vm.FilteredPlanRows.Single(r => r.Update.Id == DriverId);
        Assert.Equal(PlanItemDisposition.OptionalDriver, row.Disposition);
        Assert.True(row.CanSelect);
        Assert.False(row.IsSelected);
        vm.SelectAllApprovedCommand.Execute(null);
        Assert.False(vm.FilteredPlanRows.Single(r => r.Update.Id == DriverId).IsSelected);
    }

    [Fact]
    public async Task TickedDriver_IsInstalledWithARestorePointFirst_AndStaysTickedWhileSearching()
    {
        if (!OperatingSystem.IsWindows()) return;
        var broker = new FakeBroker();
        ActionConfirmationSpec? shown = null;
        using var vm = ViewModel(new FakeAdapter(), broker, spec => { shown = spec; return Task.FromResult(true); });
        vm.UpdateFromSnapshot(Snapshot(Driver()));
        vm.FilteredPlanRows[0].IsSelected = true;
        vm.UpdateSearchQuery = "nothing";
        vm.UpdateSearchQuery = string.Empty;
        Assert.True(vm.FilteredPlanRows[0].IsSelected);

        await vm.ApplyUpdatePlanCommand.ExecuteAsync(null);

        Assert.Equal([BrokerActionId.CreateRestorePoint, BrokerActionId.WindowsDriverInstall], broker.Steps.Select(s => s.Action));
        Assert.Contains("driver", shown!.WhatChanges, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Roll Back Driver", shown.UndoNote, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(DriverId, true)]
    [InlineData(null, false)] // there is no "install every driver" action
    [InlineData("' or Type='Driver", false)]
    public void Broker_DriverInstall_NeedsOneExactUpdate(string? target, bool expected)
    {
        var (ok, _) = BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.WindowsDriverInstall, TargetId = target });
        Assert.Equal(expected, ok);
    }

    [Fact]
    public void Broker_SearchesDriversOnlyForDriverInstalls()
    {
        Assert.Contains("Type='Driver'", BrokerScripts.BuildDriverInstall(DriverId), StringComparison.Ordinal);
        Assert.DoesNotContain("Type='Driver'", BrokerScripts.BuildWindowsUpdateInstall(null), StringComparison.Ordinal);
        Assert.Contains(WindowsUpdateCriteria.Software, BrokerScripts.BuildWindowsUpdateInstall(null), StringComparison.Ordinal);
    }

    // ---- The page ----

    [Fact]
    public void TryAgain_PutsAFailingUpdateBackInTheReadyList()
    {
        for (var i = 0; i < 3; i++) _db.RecordUpdateFailure(Update("alpha"), "boom", DateTimeOffset.UtcNow.AddDays(-9));
        using var vm = ViewModel(new FakeAdapter());
        vm.UpdateFromSnapshot(Snapshot(Update("alpha")));
        Assert.Equal(PlanItemDisposition.KeepsFailing, vm.PlanItems[0].Disposition);

        vm.TryUpdateAgainCommand.Execute(vm.PlanItems[0].Update);

        Assert.Equal(PlanItemDisposition.WillUpdate, vm.PlanItems[0].Disposition);
    }

    private MaintenancePlanItem Decide(PendingUpdateItem item, UpdateHoldRules rules) =>
        UpdatePlanner.BuildPlan(Snapshot(item), new UpdateChoices(), holds: rules).Items[0];

    private static PendingUpdateItem Update(string id, string source = "fake-manager") =>
        new() { Name = id, Id = id, Source = source, CurrentVersion = "1.0.0", AvailableVersion = "1.1.0" };

    [Fact]
    public void OptionalDrivers_AreNotReportedAsAProblem()
    {
        var onlyDriver = new DeviceScanSnapshot { Updates = new UpdateSummary { PendingUpdates = [Driver()] } };
        var both = new DeviceScanSnapshot { Updates = new UpdateSummary { PendingUpdates = [Driver(), Update("alpha")] } };

        Assert.DoesNotContain(DiagnosticRuleEngine.Evaluate(onlyDriver).Item2, f => f.RuleId == "updates.pending");
        Assert.StartsWith("1 pending", DiagnosticRuleEngine.Evaluate(both).Item2.Single(f => f.RuleId == "updates.pending").Title, StringComparison.Ordinal);
    }

    private static PendingUpdateItem Driver() => new()
    {
        Name = "Example - Net - 2.0", Id = DriverId, Source = WindowsDriverAdapter.AdapterId, CurrentVersion = "Installed", AvailableVersion = "Available",
        RequiresElevation = true, SuggestedBrokerAction = BrokerActionId.WindowsDriverInstall
    };

    private static TrackedUpdateRecord Tracked(string id, DateTimeOffset firstSeen) =>
        new() { Source = "fake-manager", PackageId = id, Version = "1.1.0", FirstSeenUtc = firstSeen };

    private static DeviceScanSnapshot Snapshot(params PendingUpdateItem[] updates) =>
        new() { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [.. updates] } };

    private static MaintenancePlan PlanFor(PendingUpdateItem update) => new() { Items = [new MaintenancePlanItem { Order = 1, Update = update }] };

    private MaintenanceExecutionService Service(FakeAdapter adapter, IBrokerClient? broker = null) =>
        new(broker ?? new FakeBroker(), new PackageAdapterRegistry([adapter], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => 100);

    private UpdatesViewModel ViewModel(FakeAdapter adapter, FakeBroker? broker = null, Func<ActionConfirmationSpec, Task<bool>>? confirm = null) => new(
        Service(adapter, broker), _db,
        (_, _, _) => Task.FromResult(true), (_, _, _, _) => Task.FromResult(true),
        () => [], _ => { }, () => true, () => { }, () => Task.CompletedTask, _ => { }, _ => { }, onConfirmSpec: confirm);

    private sealed class FakeBroker : IBrokerClient
    {
        public List<BrokerBatchStep> Steps { get; } = [];

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerResult { Succeeded = true });

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            Steps.AddRange(request.Steps);
            return Task.FromResult(new BrokerBatchResult
            {
                Succeeded = true,
                StepResults = request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true, Summary = "Done" }).ToList()
            });
        }
    }

    private sealed class FakeAdapter : IPackageManagerAdapter
    {
        private string _installed = "1.0.0";
        public bool Fail { get; init; }
        public bool Apply { get; init; } = true;
        public string Id => "fake-manager";
        public string DisplayName => "Fake Manager";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);

        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult
        {
            AdapterId = Id, IsAvailable = true,
            Applications = [new InstalledApplication { Name = "alpha", PackageId = "alpha", Version = _installed, Source = Id }]
        });

        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) =>
            Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });

        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            if (Fail) return Task.FromResult(new AdapterExecutionResult { Succeeded = false, ExitCode = 1, Summary = "Installer broke" });
            if (Apply) _installed = item.AvailableVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Updated" });
        }

        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }
}
