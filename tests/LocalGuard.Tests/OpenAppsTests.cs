using System.Diagnostics;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>An open app is never closed by force, never forgotten, and never called up to date while its old version still runs.</summary>
public sealed class OpenAppsTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-open-apps-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;
    private readonly List<string> _events = [];

    public OpenAppsTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* temp folder, best effort */ }
    }

    // ---- which folder belongs to an update ----

    private static string? FolderFor(string updateName, params (string Name, string? Folder)[] apps)
    {
        var update = new PendingUpdateItem { Name = updateName, Id = "Acme.Notes", Source = "WinGet" };
        InstallFolders.Apply([update], [.. apps.Select(a => new InstalledApplication { Name = a.Name, InstallLocation = a.Folder, Source = "WindowsRegistry" })]);
        return update.InstallFolder;
    }

    [Theory]
    [InlineData("Acme Notes", @"C:\Program Files\Acme Notes")]
    [InlineData("acme notes", @"C:\Program Files\Acme Notes")]
    [InlineData("Acme No…", @"C:\Program Files\Acme Notes")]
    [InlineData("Acme", null)]
    [InlineData("Other", null)]
    public void TheFolder_ComesFromTheAppWithTheSameName(string updateName, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, FolderFor(updateName, ("Acme Notes", "\"C:\\Program Files\\Acme Notes\\\"")));
    }

    [Theory]
    [InlineData(@"C:\")]
    [InlineData(@"C:\Program Files")]
    [InlineData(@"C:\Program Files (x86)\")]
    [InlineData(@"C:\Program Files\Common Files")]
    [InlineData(@"C:\Windows")]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"\\server\share\app")]
    [InlineData("Acme")]
    [InlineData("")]
    [InlineData(null)]
    public void AFolderThatIsShared_IsNeverUsed(string? folder)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Null(FolderFor("Acme Notes", ("Acme Notes", folder)));
    }

    [Fact]
    public void AFolderThatHoldsOtherApps_OrIsNotCertain_IsNeverUsed()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Null(FolderFor("Acme Store", ("Acme Store", @"C:\Games\Acme"), ("Some Game", @"C:\Games\Acme\games\some")));
        Assert.Null(FolderFor("Acme Notes", ("Acme Notes", @"C:\Apps\One"), ("Acme Notes", @"C:\Apps\Two")));
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Null(FolderFor("Acme Notes", ("Acme Notes", home)));
        Assert.Null(FolderFor("Acme Notes", ("Acme Notes", Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))));
    }

    // ---- updating ----

    [Fact]
    public async Task WithoutPermission_TheAppStaysOpen_AndTheResultSaysToReopenIt()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true } };

        var item = Assert.Single((await Service(apps).ExecutePlanAsync(Plan("notes"), ct: TestContext.Current.CancellationToken)).Items);

        Assert.Equal(["update notes"], _events);
        Assert.True(item.Verified);
        Assert.True(item.NeedsReopen);
        Assert.Contains("Close notes and open it again", item.Details, StringComparison.Ordinal);
    }

    /// <summary>Windows closes no window that has a question open, such as Notepad++ with "a new version is available".</summary>
    [Fact]
    public void AWindowWithAnOpenQuestion_IsAskedAgainLater_ButOnlyUntilItWasAskedOnce()
    {
        var asked = new HashSet<nint>();
        List<string> tries = [];
        bool Close(string name, bool taken) { tries.Add(name); return taken; }

        OpenApps.AskOnce(asked, 7, () => Close("question open", false));
        OpenApps.AskOnce(asked, 7, () => Close("question answered", true));
        OpenApps.AskOnce(asked, 7, () => Close("once too often", true));
        OpenApps.AskOnce(asked, 0, () => Close("no window", true));

        Assert.Equal(["question open", "question answered"], tries);
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(false, false, false)]
    [InlineData(false, null, false)]
    public void AfterAChange_TheUpdateListIsLookedUpAgain_WhenItWasThereBefore(bool always, bool? wasOnline, bool expected) =>
        Assert.Equal(expected, MainViewModel.LooksOnlineAgain(always, wasOnline is { } online ? new DeviceScanSnapshot { Updates = { OnlineChecksPerformed = online } } : null));

    [Fact]
    public async Task TheSummary_NamesChosenAppsThatStayedOld_ApartFromThoseNobodyChose()
    {
        var plan = Plan("notes", "player");
        plan.Items.Add(new MaintenancePlanItem { Order = 9, Update = new PendingUpdateItem { Name = "later" }, Disposition = PlanItemDisposition.ExcludedByUser });
        var report = await Service(new FakeOpenApps(_events) { Open = { ["notes"] = false } }).ExecutePlanAsync(plan, safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken);

        Assert.EndsWith(": 1 updated, 1 not updated (notes), 1 left for later.", UpdatesViewModel.BuildBatchSummary(report, 0), StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithPermission_TheAppIsClosedUpdatedAndOpenedAgain()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true } };

        var item = Assert.Single((await Service(apps).ExecutePlanAsync(Plan("notes"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken)).Items);

        Assert.Equal(["close notes", "update notes", "reopen notes"], _events);
        Assert.Equal("Succeeded", item.Outcome);
        Assert.False(item.NeedsReopen);
    }

    [Fact]
    public async Task AnAppThatStaysOpen_IsNotUpdated_AndTheOthersAre()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = false, ["player"] = true } };

        var report = await Service(apps).ExecutePlanAsync(Plan("notes", "player"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken);

        Assert.Equal(["close notes", "close player", "update player", "reopen player"], _events);
        var notes = report.Items.Single(i => i.Name == "notes");
        Assert.Equal("Skipped", notes.Outcome);
        Assert.Contains("still open", notes.Details, StringComparison.Ordinal);
        Assert.Equal((1, 1), (report.SucceededCount, report.SkippedCount));
        Assert.DoesNotContain(_db.GetTrackedUpdates(), t => t.Failures > 0);
    }

    [Fact]
    public async Task AnAppIsOpenedAgain_EvenWhenItsUpdateFails()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true } };

        var item = Assert.Single((await Service(apps, fail: true).ExecutePlanAsync(Plan("notes"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken)).Items);

        Assert.Equal(["close notes", "update notes", "reopen notes"], _events);
        Assert.Equal("Failed", item.Outcome);
    }

    /// <summary>The installer of Greenshot refuses while Greenshot runs, and Greenshot shows no window, only an icon next to the clock.</summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task AFailedUpdate_SaysWhenTheAppWasStillRunning(bool isRunning, bool expected)
    {
        var apps = new FakeOpenApps(_events) { HasWindow = false };
        if (isRunning) apps.Open["notes"] = false;

        var item = Assert.Single((await Service(apps, fail: true).ExecutePlanAsync(Plan("notes"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken)).Items);

        Assert.Equal("Failed", item.Outcome);
        Assert.Equal(expected, item.Details.Contains("notes was running during the update", StringComparison.Ordinal));
        Assert.Equal(expected, item.Details.Contains("next to the clock", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true, "close notes", "update notes", "reopen notes")]
    [InlineData(false, "update notes")] // a hidden helper or service, which nobody opened
    public async Task AnAppThatIsOnlyAnIconNextToTheClock_IsQuitUpdatedAndOpenedAgain(bool hasClockIcon, params string[] expected)
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true }, HasWindow = false, HasClockIcon = hasClockIcon };

        await Service(apps).ExecutePlanAsync(Plan("notes"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken);

        Assert.Equal(expected, _events);
    }

    [Fact]
    public async Task WithoutPermission_AnIconNextToTheClockIsLeftAlone_ButNamedBefore()
    {
        var service = Service(new FakeOpenApps(_events) { Open = { ["notes"] = true }, HasWindow = false, HasClockIcon = true });
        var plan = Plan("notes");

        Assert.Equal(["notes (icon next to the clock)"], await service.FindOpenAppsAsync([plan.Items[0].Update]));
        await service.ExecutePlanAsync(plan, ct: TestContext.Current.CancellationToken);

        Assert.Equal(["update notes"], _events);
    }

    [Theory]
    [InlineData(false, true, false, 0, true)] // only an icon from the start
    [InlineData(true, true, false, 5, true)] // pressing X only hid it
    [InlineData(true, true, false, 0, false)] // perhaps it is just ending
    [InlineData(true, true, true, 5, false)] // its window is open, maybe with a question
    [InlineData(true, false, false, 5, false)] // no icon, so nobody could quit it by hand either
    public void AnAppIsAskedToQuit_OnlyWhileItHasNoWindow(bool hadWindow, bool hasClockIcon, bool hasWindowNow, int secondsHidden, bool expected) =>
        Assert.Equal(expected, OpenApps.ShouldQuit(new OpenApp("a.exe", 1, DateTimeOffset.UtcNow, hadWindow, hasClockIcon), hasWindowNow, TimeSpan.FromSeconds(secondsHidden)));

    [WindowsFact]
    public void WindowsKnowsWhichProgramsHaveAnIcon()
    {
        const string icons = @"Control Panel\NotifyIconSettings";
        var registry = new FakeRegistry()
            .Set(RegistryArea.User, $@"{icons}\1", "ExecutablePath", @"{6D809377-6AF0-444B-8957-A3773F02200E}\Acme\acme.exe")
            .Set(RegistryArea.User, $@"{icons}\2", "ExecutablePath", @"D:\Tools\notes.exe")
            .Set(RegistryArea.User, $@"{icons}\3", "ExecutablePath", @"{00000000-0000-0000-0000-000000000001}\x.exe")
            .Set(RegistryArea.User, $@"{icons}\4", "UID", "7");

        var programs = ClockIcons.ReadPrograms(registry);

        Assert.Equal([Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Acme", "acme.exe"), @"D:\Tools\notes.exe"], programs.Order(StringComparer.Ordinal));
        Assert.Contains(@"d:\tools\NOTES.exe", programs);
    }

    [Theory]
    [InlineData(1, true, "1:ask 2:ask 3:ask 1:end 2:end 3:end")]
    [InlineData(0, false, "1:ask 2:ask 1:never mind 2:never mind")] // window 2 says no, for example because of unsaved work
    [InlineData(null, false, "1:ask 2:ask 1:never mind 2:never mind")] // window 2 is frozen, or belongs to an administrator program
    public void AProgramEndsOnlyWhenEveryWindowAgrees(int? answerOfTheSecond, bool expected, string messages)
    {
        var sent = new List<string>();

        var agreed = PoliteQuit.Ask([1, 2, 3], (window, message, yes) =>
        {
            sent.Add($"{window}:{(message == PoliteQuit.MayYouEnd ? "ask" : yes == 1 ? "end" : "never mind")}");
            return window == 2 ? answerOfTheSecond : 1;
        });

        Assert.Equal(expected, agreed);
        Assert.Equal(messages, string.Join(' ', sent));
    }

    /// <summary>Command line programs can be in the middle of their work, and services belong to Windows. Neither is asked.</summary>
    [WindowsFact]
    public void AProgramWithoutAnyWindow_IsNeverAskedToQuit()
    {
        using var running = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ping.exe"), "-n 30 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        try
        {
            var app = new OpenApp("ping.exe", running.Id, new DateTimeOffset(running.StartTime.ToUniversalTime()), false, true);

            Assert.False(PoliteQuit.Ask(app, NullLocalGuardLogger.Instance));
            Assert.False(running.WaitForExit(500));
        }
        finally
        {
            running.Kill();
            running.WaitForExit(5000);
        }
    }

    [Fact]
    public async Task AnAppThatCannotBeOpenedAgain_IsReported()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true }, CanReopen = false };

        var item = Assert.Single((await Service(apps).ExecutePlanAsync(Plan("notes"), safeguards: new UpdateSafeguards(CloseOpenApps: true), ct: TestContext.Current.CancellationToken)).Items);

        Assert.Contains("could not be opened again", item.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ASingleUpdate_FollowsTheSameRules()
    {
        var apps = new FakeOpenApps(_events) { Open = { ["notes"] = true } };

        await Service(apps).UpgradeSingleItemAsync(Plan("notes").Items[0].Update, new UpdateSafeguards(CloseOpenApps: true), TestContext.Current.CancellationToken);

        Assert.Equal(["close notes", "update notes", "reopen notes"], _events);
    }

    [Fact]
    public async Task AnUpdateWithoutAKnownFolder_SaysNothingAboutOpenApps()
    {
        var plan = Plan("notes");
        plan.Items[0].Update.InstallFolder = null;

        var item = Assert.Single((await Service(new FakeOpenApps(_events) { Open = { ["notes"] = true } }).ExecutePlanAsync(plan, ct: TestContext.Current.CancellationToken)).Items);

        Assert.False(item.NeedsReopen);
    }

    [Theory]
    [InlineData(false, "They stay open")]
    [InlineData(true, "Nothing is closed by force")]
    public async Task ThePersonIsToldWhichAppsAreOpen_BeforeAgreeing(bool close, string expected)
    {
        ActionConfirmationSpec? asked = null;
        using var page = new UpdatesViewModel(
            Service(new FakeOpenApps(_events) { Open = { ["notes"] = true } }), _db,
            (_, _, _) => Task.FromResult(true), (_, _, _, _) => Task.FromResult(true),
            () => [], _ => { }, () => true, () => { }, () => Task.CompletedTask, _ => { }, _ => { },
            onConfirmSpec: spec => { asked = spec; return Task.FromResult(false); });
        _db.SetUpdateWaitDays(0);
        page.UpdateFromSnapshot(new DeviceScanSnapshot { Updates = new UpdateSummary { OnlineChecksPerformed = true, PendingUpdates = [.. Plan("notes", "player").Items.Select(i => i.Update)] } });
        page.CloseOpenApps = close;

        await page.ApplyUpdatePlanCommand.ExecuteAsync(null);

        Assert.Contains("Open right now: notes.", asked!.WhatChanges, StringComparison.Ordinal);
        Assert.Contains(expected, asked.WhatChanges, StringComparison.Ordinal);
        Assert.Empty(_events);
        Assert.Equal(close, _db.GetCloseOpenAppsForUpdates());
    }

    // ---- the real thing ----

    [Fact]
    public void ARunningProgram_IsFoundOnlyInItsOwnFolder()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Path.Combine(_dir, "app");
        Directory.CreateDirectory(folder);
        Directory.CreateDirectory($"{folder}2");
        var program = Path.Combine(folder, "lg-test-ping.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), program);
        var before = DateTimeOffset.UtcNow.AddSeconds(-2);
        using var running = Process.Start(new ProcessStartInfo(program, "-n 30 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false })!;
        try
        {
            var apps = new OpenApps(NullLocalGuardLogger.Instance);
            var found = Assert.Single(apps.Find(folder));

            Assert.Equal(program, found.ProgramFile, ignoreCase: true);
            Assert.Equal(running.Id, found.ProcessId);
            Assert.False(found.HasWindow);
            Assert.InRange(found.StartedUtc, before, DateTimeOffset.UtcNow.AddSeconds(1));
            Assert.Empty(apps.Find($"{folder}2"));
            Assert.Empty(apps.Find(folder[..^1]));
        }
        finally
        {
            running.Kill();
            running.WaitForExit(5000);
        }
    }

    private MaintenanceExecutionService Service(FakeOpenApps apps, bool fail = false) =>
        new(new NoBroker(), new PackageAdapterRegistry([new FakeAdapter(_events) { Fail = fail }], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => 100, openApps: apps, watchFor: TimeSpan.Zero);

    private static MaintenancePlan Plan(params string[] names) => new()
    {
        Items = [.. names.Select((n, i) => new MaintenancePlanItem
        {
            Order = i + 1, Disposition = PlanItemDisposition.WillUpdate,
            Update = new PendingUpdateItem { Name = n, Id = n, Source = "fake", CurrentVersion = "1.0", AvailableVersion = "1.1", InstallFolder = n }
        })]
    };

    /// <summary>Open apps by folder. The value says whether the app closes when it is asked to.</summary>
    private sealed class FakeOpenApps(List<string> events) : IOpenApps
    {
        private readonly HashSet<string> _reopened = new(StringComparer.Ordinal);
        public Dictionary<string, bool> Open { get; } = [];
        public bool CanReopen { get; init; } = true;
        public bool HasWindow { get; init; } = true;
        public bool HasClockIcon { get; init; }

        public IReadOnlyList<OpenApp> Find(string folder) =>
            Open.ContainsKey(folder) || _reopened.Contains(folder)
                ? [new OpenApp($"{folder}.exe", 1, _reopened.Contains(folder) ? DateTimeOffset.UtcNow.AddMinutes(1) : DateTimeOffset.UtcNow.AddHours(-1), HasWindow, HasClockIcon)]
                : [];

        public Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct)
        {
            var name = Path.GetFileNameWithoutExtension(apps[0].ProgramFile);
            events.Add($"close {name}");
            if (Open[name]) Open.Remove(name);
            return Task.FromResult(!Open.ContainsKey(name));
        }

        public OpenOutcome Reopen(OpenApp app)
        {
            var name = Path.GetFileNameWithoutExtension(app.ProgramFile);
            events.Add($"reopen {name}");
            if (CanReopen) _reopened.Add(name);
            return CanReopen ? OpenOutcome.Opened : OpenOutcome.Failed;
        }
    }

    private sealed class NoBroker : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class FakeAdapter(List<string> events) : IPackageManagerAdapter
    {
        private readonly List<InstalledApplication> _installed = [];
        public bool Fail { get; init; }
        public string Id => "fake";
        public string DisplayName => "Fake";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, Applications = _installed });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) => Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });

        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            events.Add($"update {item.Id}");
            if (!Fail) _installed.Add(new InstalledApplication { Name = item.Name, PackageId = item.Id, Version = item.AvailableVersion, Source = Id });
            return Task.FromResult(new AdapterExecutionResult { Succeeded = !Fail, ExitCode = Fail ? 1 : 0, Summary = Fail ? "Failed" : "Updated." });
        }

        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }
}
