using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using LocalGuard.Platform.Windows.Network;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>The pages with everything around them, on a made-up PC. Nothing real is changed.</summary>
internal sealed class PageStage : IDisposable
{
    public string Dir { get; } = Directory.CreateTempSubdirectory("lg-pages-").FullName;

    /// <summary>What was started, opened or said, in order.</summary>
    public List<string> Did { get; } = [];
    public Question? Asked { get; private set; }
    public bool Agrees { get; set; }
    public RunningWork? Work { get; set; }
    public LocalGuardDb Db { get; }
    public Shell Shell { get; }
    public PackageAdapterRegistry Registry { get; }
    public UpdatesViewModel Updates { get; }
    public ScheduleViewModel Schedule { get; }
    public AppsViewModel Apps { get; }
    public UpdatesPages UpdatesPages { get; }
    public AppsPages AppsPages { get; }

    public List<BrokerBatchRequest> Batches { get; } = [];
    public ChosenFile? FileToOpen { get; set; }
    public byte[]? Saved { get; private set; }
    public List<CachePlace> Caches { get; } = [];
    public PretendBin Bin { get; } = new();
    public FakeUserPath UserPath { get; } = new();
    public StorageViewModel Storage { get; }
    public SpaceFinderViewModel Finder { get; } = new();
    public PcViewModel Pc { get; }
    public PathViewModel PathFolders { get; }
    public AppListsViewModel Lists { get; }
    public StoragePages StoragePages { get; }
    public PcPages PcPages { get; }
    public List<Row> Problems { get; } = [];
    private List<Group> Trouble => Problems.Count == 0 ? [] : [new Group("Can wait", Problems) { Sign = Tone.Later }];
    public SecurityViewModel Security { get; }
    public SecurityPages SecurityPages { get; }

    /// <summary>What the administrator helper was asked to change under Security. The third value is what an undo puts back.</summary>
    public List<(BrokerActionId Action, string? Target, string? Previous)> Changes { get; } = [];
    public bool ChangeWorks { get; set; } = true;

    /// <summary>The helper went away before it said how it ended.</summary>
    public bool IsAnswerLost { get; set; }
    private bool _isBusy;
    public bool ShowsTechnicalDetails { get; set; } = true;
    public NetworkViewModel Network { get; }
    public NetworkPages NetworkPages { get; }
    public List<string> Forgotten { get; } = [];
    public string? WhyNotForgotten { get; set; }
    public List<string> AskedNames { get; } = [];
    public int Looks { get; private set; }

    /// <summary>The scan that was shown again after something in it was settled.</summary>
    public DeviceScanSnapshot? ShownAgain { get; private set; }
    public RotatingFileLogger Logger { get; }
    public ActivityViewModel Activity { get; }
    public ReportsViewModel Reports { get; }
    public LogViewModel Log { get; }
    public ActivityPages ActivityPages { get; }
    public SettingsViewModel Settings { get; }
    public OwnUpdateViewModel OwnUpdate { get; }
    public SettingsPages SettingsPages { get; }
    public string? Copied { get; private set; }
    public byte[] LicensePublicKey { get; }
    private readonly System.Security.Cryptography.ECDsa _licenseKey = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
    private readonly OwnReleases _releases;
    private readonly AppUpdateService _ownUpdates;

    public PageStage(Func<LocalGuardDb, string, UninstallService>? uninstaller = null, params IPackageManagerAdapter[] managers)
    {
        Db = new LocalGuardDb(Path.Combine(Dir, "t.db"));
        Db.SetUpdateWaitDays(0);
        Shell = new Shell
        {
            Confirm = spec => { Asked = spec; return Task.FromResult(Agrees); }, LookOnline = () => Do("online"), Scan = () => Do("scan"), TryBegin = () => !_isBusy && (_isBusy = true), End = () => _isBusy = false,
            Rescan = () => { Assert.True(_isBusy, "This scan runs without the lock, so something else can start next to it."); return Do("scan again"); }, Stop = () => Did.Add("stop"), Work = () => Work, ShowsTechnicalDetails = () => ShowsTechnicalDetails, OpenPage = path => Did.Add(path), OpenWindows = page => Did.Add($"windows {page.Address}"),
            Notify = (text, _) => Did.Add(text), RunAsAdmin = (action, _, _) => { Did.Add($"{action}"); return Task.FromResult(new BrokerResult { Succeeded = true }); },
            RunManyAsAdmin = batch => { Batches.Add(batch); return Task.FromResult(new BrokerBatchResult { Succeeded = true, CompletedCount = batch.Steps.Count }); },
            OpenFile = _ => Task.FromResult(FileToOpen), SaveFile = (choice, content) => { Saved = content; return Task.FromResult<string?>($"{choice.Name}.{choice.Extension}"); }
        };
        Registry = new PackageAdapterRegistry(managers, NullLocalGuardLogger.Instance);
        var executor = new MaintenanceExecutionService(new AppTestEnv.StubBrokerClient(), Registry, Db, freeSystemDriveGb: () => 100);
        Updates = new UpdatesViewModel(executor, Db, Shell, new UpdateHelpers { GoBack = r => { Did.Add($"back {r.PackageId}"); return Task.FromResult((true, "It is back.")); } })
        {
            ReadWhatsNew = (update, _) => Task.FromResult(update.Id == "quiet" ? new WhatsNew("Faster.\nNicer.", "https://example.com/new") : new WhatsNew(null, null, "WinGet did not answer."))
        };
        Schedule = new ScheduleViewModel(Db, new LocalNotificationService(show: (_, _, _) => Task.FromResult((true, "Shown."))), Shell);
        var pictures = new AppPictures((_, _) => null);
        UpdatesPages = new UpdatesPages(Updates, pictures, Shell);
        Apps = new AppsViewModel(Registry, executor, Db, Shell, uninstaller?.Invoke(Db, Dir));
        AppsPages = new AppsPages(Apps, Updates, UpdatesPages, pictures, Shell);
        Storage = new StorageViewModel(new SafeCacheCleaner(Db, () => Caches, isRunning: _ => false), Db, Shell, new RecycleBinCleaner(Db, Bin, NullLocalGuardLogger.Instance));
        Pc = new PcViewModel(Db, Shell);
        PathFolders = new PathViewModel(new PathRepairService(Db, UserPath), Shell);
        Lists = new AppListsViewModel(Db, new SetupInstaller((batch, _, _) => { Batches.Add(batch); return Task.FromResult(new BrokerBatchResult { FailedCount = batch.Steps.Count, FailureReason = "The source did not answer." }); },
            (file, arguments, _, _) => { Did.Add($"{file} {string.Join(' ', arguments)}"); return Task.FromResult(new ProcessRunResult(false, 1, string.Empty, "No such app.", false)); }, () => { }), Shell);
        StoragePages = new StoragePages(Storage, Finder, Shell);
        PcPages = new PcPages(Pc, PathFolders, Lists, pictures, Shell, _ => Trouble);
        Security = new SecurityViewModel(new LocalAdvisoryService(Dir), Db, Shell, (action, target, previous, _) => { Changes.Add((action, target, previous)); return Task.FromResult(new BrokerResult { Succeeded = ChangeWorks && !IsAnswerLost, IsAnswerMissing = IsAnswerLost }); });
        SecurityPages = new SecurityPages(Security, pictures, Shell, _ => Trouble, updates => { Did.Add($"update {string.Join(",", updates.Select(u => u.Id))}"); return Task.CompletedTask; });
        Network = new NetworkViewModel(Db, Shell, new NetworkTools
        {
            ReadTraffic = () => { Looks++; return NetworkPagesTests.Traffic(); }, ForgetWifi = name => { if (WhyNotForgotten is null) Forgotten.Add(name); return WhyNotForgotten; },
            FindNames = (addresses, _) => { AskedNames.AddRange(addresses); return Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>(StringComparer.Ordinal) { ["203.0.113.5"] = "chat.example.com" }); }
        }, scan => ShownAgain = scan);
        NetworkPages = new NetworkPages(Network, pictures, Shell, _ => Trouble);
        Logger = new RotatingFileLogger(Path.Combine(Dir, "logs"));
        Activity = new ActivityViewModel(Db);
        Log = new LogViewModel(Logger);
        LicensePublicKey = _licenseKey.ExportSubjectPublicKeyInfo();
        Settings = new SettingsViewModel(Db, new OfflineLicenseService(Db, LicensePublicKey), Shell, () => Did.Add("plan"));
        Reports = new ReportsViewModel(Db, Logger, Shell, () => Settings.HidesPersonalDetails, text => { Copied = text; return Task.FromResult(true); }) { OpenPath = (path, _, _) => Did.Add($"open {Path.GetFileName(path)}") };
        ActivityPages = new ActivityPages(Activity, Reports, Log, Shell, () => Do("administrator"), () => Activity.Scan is { } scan ? [.. Core.Reports.TodoList.Build(scan, null).Items] : [], new UpdateHistoryPages(Updates, pictures, Shell));
        _releases = new OwnReleases(() => OwnVersion);
        _ownUpdates = new AppUpdateService(httpHandler: _releases, currentVersionOverride: "0.7.0");
        OwnUpdate = new OwnUpdateViewModel(Db, _ownUpdates, Shell, Dir) { StartInstaller = (_, _, _) => { Did.Add("installer"); return Task.FromResult<string?>("The person said no."); } };
        SettingsPages = new SettingsPages(Settings, OwnUpdate, Shell, new UpdateSettingsPages(Updates, Schedule, pictures, Shell, [new UpdateSource("WinGet", "WinGet"), new UpdateSource("npm", "npm")]));
    }

    /// <summary>The newest version on the pretended page of LocalGuard.</summary>
    public string OwnVersion { get; set; } = "0.7.0";

    public string LicenseKey(DateTimeOffset? end = null) =>
        OfflineLicenseService.SignPayload(new LicensePayload { LicenseId = "L-1", HolderName = "Example Person", Tier = LicenseTier.Pro, ExpiresUtc = end }, _licenseKey);

    private Task Do(string what)
    {
        Did.Add(what);
        return Task.CompletedTask;
    }

    public void Show(DeviceScanSnapshot scan)
    {
        Updates.UpdateFromSnapshot(scan);
        Schedule.UpdateFromSnapshot(scan);
        Apps.UpdateFromSnapshot(scan);
        Storage.UpdateFromSnapshot(scan);
        PathFolders.Read();
        Lists.UpdateFromSnapshot(scan);
        Pc.UpdateFromSnapshot(scan);
        Security.UpdateFromSnapshot(scan);
        Network.UpdateFromSnapshot(scan);
        Activity.Show(scan, null);
        Reports.Show(scan, null);
    }

    public Page At(string path) => new IPageSource[] { UpdatesPages, AppsPages, StoragePages, PcPages, SecurityPages, NetworkPages, ActivityPages, SettingsPages }.Select(s => s.Build(path)).First(p => p is not null)!;

    /// <summary>The page behind a row, found by its title as a person does.</summary>
    public Page Open(string list, string title) => At(At(list).Groups.SelectMany(g => g.Visible).OfType<Row>().First(r => r.Title == title && r.Path is not null).Path!);

    public void Dispose()
    {
        Updates.Dispose();
        Network.Dispose();
        _ownUpdates.Dispose();
        _releases.Dispose();
        _licenseKey.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(Dir, recursive: true);
    }
}
