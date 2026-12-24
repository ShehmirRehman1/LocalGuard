using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>
/// An app counts as uninstalled only when Windows no longer lists it. WinGet reports success as soon as an uninstaller has started
/// a copy of itself, while that copy still asks "Are you sure?". No real app is uninstalled here.
/// </summary>
public sealed class UninstallCheckTests : IDisposable
{
    private const string Key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PAINT";
    private static readonly UninstallWaits Quick = new(TimeSpan.FromMilliseconds(5), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(150));
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-uninstall-check-").FullName;
    private readonly LocalGuardDb _db;
    private readonly List<(string Text, ToastSeverity Severity)> _messages = [];
    private readonly List<ActionConfirmationSpec> _asked = [];
    private IRegistryReader _registry;
    private int _managerRuns;

    public UninstallCheckTests()
    {
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        _db.Initialize();
        var program = Path.Combine(_dir, "uninstall.exe");
        File.WriteAllText(program, "x");
        _registry = new FakeRegistry().Set(RegistryArea.Machine, Key, "DisplayName", "Acme Paint").Set(RegistryArea.Machine, Key, "DisplayVersion", "1.0").Set(RegistryArea.Machine, Key, "UninstallString", $"\"{program}\"");
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    private async Task UninstallAsync(string source, bool uninstallerWorks, bool managerWorks = false, string version = "1.0")
    {
        var live = new LiveRegistry(() => _registry);
        void Remove() => _registry = new FakeRegistry();
        var uninstaller = new ProgramUninstaller(live, () => new OneStep(uninstallerWorks ? Remove : null), Quick, NullLocalGuardLogger.Instance);
        var service = new UninstallService(new NoHelper(), _db, live, uninstaller, new LeftoverFinder(new LeftoverPlaces([], [], [], []), live, _ => null, NullLocalGuardLogger.Instance),
            new SetAsideStore(Path.Combine(_dir, "Own")), new SetAsideStore(Path.Combine(_dir, "Shared")));
        var adapters = new PackageAdapterRegistry([new Manager(source, () => { _managerRuns++; if (managerWorks) Remove(); })], NullLocalGuardLogger.Instance);
        var page = new ApplicationsViewModel(adapters, (_, _, _) => Task.CompletedTask, new MaintenanceExecutionService(new NoHelper(), adapters, _db), _db,
            (_, _, _, _) => Task.FromResult(true), () => true, () => { }, () => Task.CompletedTask, _ => { }, () => { },
            onConfirmSpec: spec => { _asked.Add(spec); return Task.FromResult(true); }, onNotify: (text, severity) => _messages.Add((text, severity)), uninstaller: service);
        await page.UninstallApplicationCommand.ExecuteAsync(new InstalledApplication { Name = "Acme Paint", PackageId = "Acme.Paint", Version = version, Source = source });
    }

    [WindowsTheory]
    [InlineData(true, ToastSeverity.Success, "was uninstalled")]
    [InlineData(false, ToastSeverity.Error, "still installed")]
    public async Task AWinGetApp_UsesItsOwnUninstaller_WhichIsWatchedUntilTheAppIsGone(bool works, ToastSeverity severity, string text)
    {
        await UninstallAsync("WinGet", uninstallerWorks: works);

        Assert.Equal(0, _managerRuns);
        Assert.Contains("uninstall.exe", Assert.Single(_asked).Target, StringComparison.Ordinal);
        Assert.Equal(severity, Assert.Single(_messages).Severity);
        Assert.Contains(text, _messages[0].Text, StringComparison.Ordinal);
    }

    [WindowsTheory]
    [InlineData("Chocolatey", "1.0")]
    [InlineData("WinGet", "2.0")] // the entry with this name is perhaps another app, so its uninstaller is not started
    public async Task WhenAManagerClaimsSuccess_ButWindowsStillListsTheApp_ThatIsAFailure_AlsoInTheRecords(string source, string version)
    {
        await UninstallAsync(source, uninstallerWorks: true, version: version);

        Assert.Equal(1, _managerRuns);
        Assert.Equal(ToastSeverity.Error, Assert.Single(_messages).Severity);
        Assert.Contains("still in the Windows list", _messages[0].Text, StringComparison.Ordinal);
        Assert.Equal("Failed", Assert.Single(_db.GetRecentAuditEvents()).Result);
    }

    [WindowsTheory]
    [InlineData("Chocolatey", true)] // it is gone
    [InlineData("npm", false)] // npm packages are never in the Windows list, so an app with the same name there says nothing
    public async Task WhenAManagerReallyRemovedIt_ThatIsASuccess(string source, bool managerWorks)
    {
        await UninstallAsync(source, uninstallerWorks: true, managerWorks: managerWorks);

        Assert.Equal(1, _managerRuns);
        Assert.Equal(ToastSeverity.Success, Assert.Single(_messages).Severity);
        Assert.Equal("Succeeded", Assert.Single(_db.GetRecentAuditEvents()).Result);
    }

    private sealed class LiveRegistry(Func<IRegistryReader> current) : IRegistryReader
    {
        public object? GetValue(RegistryArea area, string path, string name) => current().GetValue(area, path, name);
        public IReadOnlyList<string> GetValueNames(RegistryArea area, string path) => current().GetValueNames(area, path);
        public IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path) => current().GetSubKeyNames(area, path);
    }

    private sealed class OneStep(Action? step) : IProgramRun
    {
        private bool _ran;
        public StartResult Start(ProgramCommand command) => StartResult.Started;

        public bool IsRunning()
        {
            if (_ran) return false;
            _ran = true;
            step?.Invoke();
            return true;
        }
    }

    private sealed class NoHelper : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    private sealed class Manager(string id, Action uninstall) : IPackageManagerAdapter
    {
        public string Id => id;
        public string DisplayName => id;
        public AdapterCapabilities Capabilities => AdapterCapabilities.Uninstall;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => throw new NotSupportedException();

        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct)
        {
            uninstall();
            return Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = $"Uninstall of {packageId} succeeded." });
        }
    }
}
