using System.Xml;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>An app is called broken only with proof, and then its old version really comes back.</summary>
public sealed class UpdateStartCheckTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-start-").FullName;
    private readonly LocalGuardDb _db;
    private string App => Path.Combine(_dir, "notes");
    private string Program => Path.Combine(App, "notes.exe");

    public UpdateStartCheckTests()
    {
        Directory.CreateDirectory(App);
        File.Copy(typeof(UpdateStartCheckTests).Assembly.Location, Program); // any whole program file
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    // ---- program files ----

    [Fact]
    public void ACutOffFile_IsDamaged_AndAWholeOneIsNot()
    {
        Assert.False(ProgramFiles.IsDamaged(Program));
        CutOff();
        Assert.True(ProgramFiles.IsDamaged(Program));
        File.WriteAllText(Program, "not a program");
        Assert.True(ProgramFiles.IsDamaged(Program));
        Assert.Null(ProgramFiles.IsDamaged(Path.Combine(App, "missing.exe")));
    }

    [Fact]
    public void TheMainProgram_IsTakenOnlyWhenItIsClear()
    {
        Assert.Equal("notes.exe", ProgramFiles.FindMain(["notes.exe", "unins000.exe", "NotesUpdater.exe", "crashpad_handler.exe"]));
        Assert.Null(ProgramFiles.FindMain(["notes.exe", "editor.exe"]));
        Assert.Null(ProgramFiles.FindMain([]));
    }

    // ---- after an update ----

    [Fact]
    public async Task AnAppThatRuns_IsLeftAlone()
    {
        var adapter = new Adapter();
        var item = await UpdateAsync(adapter, new Opener { Runs = true });
        Assert.Equal("Succeeded", item.Outcome);
        Assert.Contains("opened and runs", item.Details, StringComparison.Ordinal);
        Assert.Null(adapter.WentBackTo);
    }

    [Fact]
    public async Task AnAppThatCrashes_GetsItsOldVersionBack_AndTheBrokenOneIsNotOfferedAgain()
    {
        var adapter = new Adapter();
        var item = await UpdateAsync(adapter, new Opener(), new Crashes(Program));

        Assert.Equal(("Failed", true), (item.Outcome, item.WentBack));
        Assert.Equal("1.0", adapter.WentBackTo);
        Assert.Contains("c0000005", item.Details, StringComparison.Ordinal);
        Assert.True(Assert.Single(_db.GetRecentRollbackRecords(5)).RolledBack);
        Assert.Contains(_db.GetRecentAuditEvents(5), a => a.Action == "Rollback_fake" && a.Result == "Succeeded");

        var held = _db.GetUpdateHoldRules().Check(Update(), []);
        Assert.Equal(PlanItemDisposition.KeepsFailing, held?.Disposition);
        Assert.Contains("did not start", held?.Reason, StringComparison.Ordinal);
        _db.TrackUpdates([new PendingUpdateItem { Id = "notes", Source = "fake", AvailableVersion = "1.2" }], DateTimeOffset.UtcNow);
        Assert.False(Assert.Single(_db.GetTrackedUpdates()).DoesNotStart);
    }

    [Fact]
    public async Task WhenGoingBackIsOff_OrFails_ItSaysSo()
    {
        var adapter = new Adapter();
        var item = await UpdateAsync(adapter, new Opener(), new Crashes(Program), goBack: false);
        Assert.Equal(("Failed", false), (item.Outcome, item.WentBack));
        Assert.Null(adapter.WentBackTo);
        Assert.Contains("Installed lately", item.Details, StringComparison.Ordinal);
        Assert.True(Assert.Single(_db.GetRecentRollbackRecords(5)).CanRollbackNow);

        item = await UpdateAsync(new Adapter { RollbackWorks = false }, new Opener(), new Crashes(Program));
        Assert.False(item.WentBack);
        Assert.Contains("failed", item.Details, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)] // the crash record of another program in the same folder
    [InlineData(true)] // no crash records at all
    public async Task WithoutProof_NothingIsCalledBroken(bool isUnreadable)
    {
        var adapter = new Adapter();
        var item = await UpdateAsync(adapter, new Opener(), new Crashes(isUnreadable ? null : Path.Combine(App, "helper.exe")));
        Assert.Equal("Succeeded", item.Outcome);
        Assert.Null(adapter.WentBackTo);
        Assert.Contains("open it once yourself", item.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ADamagedProgram_IsNoticedWithoutOpeningAnything()
    {
        var opener = new Opener();
        var item = await UpdateAsync(new Adapter { OnUpgrade = CutOff }, opener, openToTest: false);
        Assert.True(item.WentBack);
        Assert.Contains("damaged", item.Details, StringComparison.Ordinal);
        Assert.Equal(0, opener.Opened);
    }

    [Fact]
    public async Task AFailedUpdateThatRemovedTheApp_IsUndone_ButAMovedProgramIsNot()
    {
        Assert.True((await UpdateAsync(new Adapter { Fails = true, OnUpgrade = () => File.Delete(Program) }, new Opener(), openToTest: false)).WentBack);

        File.Copy(typeof(UpdateStartCheckTests).Assembly.Location, Program);
        var item = await UpdateAsync(new Adapter { OnUpgrade = () => File.Delete(Program) }, new Opener(), openToTest: false);
        Assert.Equal(("Succeeded", false), (item.Outcome, item.WentBack));
    }

    [Fact]
    public async Task AFileWindowsCannotRun_IsBroken_AndOneThatOnlyFailsToOpenIsNot()
    {
        Assert.True((await UpdateAsync(new Adapter(), new Opener { Outcome = OpenOutcome.Broken })).WentBack);
        Assert.Equal("Succeeded", (await UpdateAsync(new Adapter(), new Opener { Outcome = OpenOutcome.Failed })).Outcome);
    }

    [Fact]
    public async Task WithoutTheTest_NoAppIsOpened()
    {
        var opener = new Opener { Runs = true };
        await UpdateAsync(new Adapter(), opener, openToTest: false);
        Assert.Equal(0, opener.Opened);
    }

    // ---- days later ----

    private static readonly DateTimeOffset Now = new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Folder = Path.Combine(Path.GetTempPath(), "acme");

    private static CrashRecord Crash(double daysAgo, double? startedDaysAgo = null, string program = "acme.exe") => new(Now.AddDays(-daysAgo), Now.AddDays(-(startedDaysAgo ?? daysAgo)), Path.Combine(Folder, program), "c0000005");

    private static PackageRollbackRecord Updated(double daysAgo, bool rolledBack = false) => new() { PackageName = "Acme", InstallFolder = Folder, PreviousVersion = "1", NewVersion = "2", TimestampUtc = Now.AddDays(-daysAgo), RolledBack = rolledBack };

    [Fact]
    public void AppsThatCrashSinceTheirUpdate_AreFound()
    {
        Assert.Equal(2, Assert.Single(CrashesAfterUpdates.Find([Updated(3)], [Crash(1), Crash(2)], Now)).Crashes);
        Assert.Empty(CrashesAfterUpdates.Find([Updated(3)], [Crash(1)], Now)); // once can be chance
        Assert.Empty(CrashesAfterUpdates.Find([Updated(3)], [Crash(1), Crash(2), Crash(5)], Now)); // crashed before too
        Assert.Empty(CrashesAfterUpdates.Find([Updated(3)], [Crash(1, startedDaysAgo: 4), Crash(2, startedDaysAgo: 4)], Now)); // still the old version
        Assert.Empty(CrashesAfterUpdates.Find([Updated(3, rolledBack: true), Updated(9)], [Crash(1), Crash(2)], Now)); // already undone
        Assert.Empty(CrashesAfterUpdates.Find([Updated(20)], [Crash(1), Crash(2)], Now)); // too long ago
    }

    private const string Entry = """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Application Error'/><EventID>1000</EventID><TimeCreated SystemTime='2026-12-21T07:18:45.4282833Z'/></System>
        <EventData><Data Name='AppName'>acme.exe</Data><Data Name='ExceptionCode'>c0000008</Data><Data Name='ProcessCreationTime'>0x1dd911b772c96d4</Data><Data Name='AppPath'>C:\Acme\acme.exe</Data></EventData></Event>
        """;

    [Fact]
    public void WindowsCrashRecords_AreRead()
    {
        var events = WindowsCrashRecords.ReadXml($"{Entry}\r\n{Entry}\r\n");
        Assert.Equal(2, events.Count);
        var crash = WindowsCrashRecords.Parse(events[0])!;
        Assert.Equal((@"C:\Acme\acme.exe", "c0000008"), (crash.Program, crash.Code));
        Assert.InRange(crash.ProgramStartedUtc, crash.TimeUtc.AddHours(-1), crash.TimeUtc);
        Assert.Null(WindowsCrashRecords.Parse(WindowsCrashRecords.ReadXml(Entry.Replace("AppPath", "Other", StringComparison.Ordinal))[0]));
        Assert.Empty(WindowsCrashRecords.ReadXml(string.Empty));
        Assert.Throws<XmlException>(() => WindowsCrashRecords.ReadXml("<Event>"));
    }

    [Fact]
    public async Task TheRealWindowsRecords_CanBeRead()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.NotNull(await new WindowsCrashRecords(NullLocalGuardLogger.Instance).ReadAsync(DateTimeOffset.UtcNow.AddDays(-14), CancellationToken.None));
    }

    // ---- helpers ----

    private void CutOff()
    {
        using var file = new FileStream(Program, FileMode.Open);
        file.SetLength(file.Length / 2);
    }

    private PendingUpdateItem Update() => new() { Name = "notes", Id = "notes", Source = "fake", CurrentVersion = "1.0", AvailableVersion = "1.1", InstallFolder = App };

    private async Task<BatchExecutionItem> UpdateAsync(Adapter adapter, Opener opener, Crashes? crashes = null, bool goBack = true, bool openToTest = true)
    {
        var service = new MaintenanceExecutionService(new NoBroker(), new PackageAdapterRegistry([adapter], NullLocalGuardLogger.Instance), _db, freeSystemDriveGb: () => 100, openApps: opener, crashes: crashes ?? new Crashes(null), watchFor: TimeSpan.Zero);
        return await service.UpgradeSingleItemAsync(Update(), new UpdateSafeguards(OpenToTest: openToTest, GoBackWhenBroken: goBack));
    }

    private sealed class Opener : IOpenApps
    {
        private OpenApp? _running;
        public bool Runs { get; init; }
        public OpenOutcome Outcome { get; init; } = OpenOutcome.Opened;
        public int Opened { get; private set; }
        public IReadOnlyList<OpenApp> Find(string folder) => _running is { } app ? [app] : [];

        public Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct)
        {
            _running = null;
            return Task.FromResult(true);
        }

        public OpenOutcome Reopen(OpenApp app)
        {
            Opened++;
            if (Runs) _running = app with { ProcessId = 1, StartedUtc = DateTimeOffset.UtcNow };
            return Outcome;
        }
    }

    private sealed class Crashes(string? program) : ICrashRecords
    {
        public Task<(IReadOnlyList<CrashRecord> Crashes, DateTimeOffset? KeptSince)?> ReadAsync(DateTimeOffset since, CancellationToken ct) =>
            Task.FromResult<(IReadOnlyList<CrashRecord>, DateTimeOffset?)?>(program is null ? null : ([new CrashRecord(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, program, "c0000005")], null));
    }

    private sealed class NoBroker : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class Adapter : IPackageManagerAdapter
    {
        private string _installed = "1.0";
        public bool Fails { get; init; }
        public bool RollbackWorks { get; init; } = true;
        public Action? OnUpgrade { get; init; }
        public string? WentBackTo { get; private set; }
        public string Id => "fake";
        public string DisplayName => "Fake";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id, IsAvailable = true, Applications = [new InstalledApplication { Name = "notes", PackageId = "notes", Version = _installed, Source = Id }] });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) => Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });

        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            OnUpgrade?.Invoke();
            if (!Fails) _installed = item.AvailableVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = !Fails, Summary = Fails ? "Failed." : "Updated." });
        }

        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            WentBackTo = targetVersion;
            if (RollbackWorks) _installed = targetVersion;
            return Task.FromResult(new AdapterExecutionResult { Succeeded = RollbackWorks, Summary = "Done." });
        }

        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }
}
