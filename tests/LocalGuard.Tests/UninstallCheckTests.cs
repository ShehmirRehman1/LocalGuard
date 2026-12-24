using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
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
    private static readonly UninstallWaits Quick = new(TimeSpan.FromMilliseconds(5), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(60), TimeSpan.FromSeconds(30));
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-uninstall-check-").FullName;
    private readonly LocalGuardDb _db;
    private readonly List<(string Text, ToastSeverity Severity)> _messages = [];
    private readonly List<ActionConfirmationSpec> _asked = [];
    private IRegistryReader _registry;
    private int _managerRuns;
    private string? _winGetKey = $@"Machine\{Key}";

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

    private async Task UninstallAsync(string source, bool uninstallerWorks, bool managerWorks = false)
    {
        var live = new LiveRegistry(() => _registry);
        void Remove() => _registry = new FakeRegistry();
        var uninstaller = new ProgramUninstaller(live, () => new OneStep(uninstallerWorks ? Remove : null), Quick, NullLocalGuardLogger.Instance);
        var service = new UninstallService(new NoHelper(), _db, live, uninstaller, new LeftoverFinder(new LeftoverPlaces([], [], [], [], []), live, _ => null, NullLocalGuardLogger.Instance),
            new SetAsideStore(Path.Combine(_dir, "Own")), new SetAsideStore(Path.Combine(_dir, "Shared")), (id, _) => Task.FromResult(id == "Acme.Paint" ? _winGetKey : null));
        var adapters = new PackageAdapterRegistry([new Manager(source, () => { _managerRuns++; if (managerWorks) Remove(); })], NullLocalGuardLogger.Instance);
        var page = new AppsViewModel(adapters, new MaintenanceExecutionService(new NoHelper(), adapters, _db), _db, new Shell
        {
            Confirm = spec => { _asked.Add(spec); return Task.FromResult(true); }, Notify = (text, severity) => _messages.Add((text, severity))
        }, service);
        page.UpdateFromSnapshot(new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory
            {
                Applications = [new InstalledApplication
                {
                    Name = source == "WinGet" ? "Acme.Paint" : "Acme Paint", // WinGet's list of installed apps has no other name
                    PackageId = "Acme.Paint", Version = "1.0", Source = source
                }]
            }
        });
        await page.UninstallAsync(page.Apps[0].Key);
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

    [WindowsFact]
    public async Task AWinGetAppThatIsNotInTheWindowsList_IsLeftToWinGet()
    {
        _winGetKey = null;
        await UninstallAsync("WinGet", uninstallerWorks: true);

        Assert.Equal(1, _managerRuns);
    }

    [WindowsFact]
    public async Task WhenChocolateyClaimsSuccess_ButWindowsStillListsTheApp_ThatIsAFailure_AlsoInTheRecords()
    {
        await UninstallAsync("Chocolatey", uninstallerWorks: true);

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

    /// <summary>These lines were copied from WinGet 1.30, with another app name. The words before the colon differ by language.</summary>
    [Theory]
    [InlineData(@"Local Identifier: ARP\Machine\X86\Paint", @"Machine\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Paint")]
    [InlineData(@"Lokaler Bezeichner: ARP\Machine\X64\{12345678-0000-0000-0000-000000000000}", @"Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{12345678-0000-0000-0000-000000000000}")]
    [InlineData(@"Local Identifier: ARP\User\X86\Acme Paint_is1", @"User\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Acme Paint_is1")]
    [InlineData(@"Local Identifier: MSIX\Acme.Paint_1.0.0.0_x64__abc", null)]
    [InlineData("Local Identifier: ARP\\Machine\\X64\\One\r\nLocal Identifier: ARP\\Machine\\X64\\Two", null)] // two copies: not clear which one
    public void WinGetNamesTheExactEntry(string line, string? key) =>
        Assert.Equal(key, WinGetWindowsEntry.ParseKey($"Acme Paint [Acme.Paint]\r\nVersion: 1.0\r\n{line}\r\nInstalled Scope: Machine\r\n"));

    [Theory]
    [InlineData(0, false, "still lists it")] // found: it is still there
    [InlineData(unchecked((int)0x8A150014), true, "succeeded")] // no such app
    [InlineData(1, true, "could not check")]
    public async Task AfterWinGetUninstalled_ItIsAskedAgain(int listExitCode, bool succeeds, string expected)
    {
        var adapter = new WinGetAdapter(NullLocalGuardLogger.Instance, (args, _, _) => Task.FromResult(new ProcessRunResult(true, args[0] == "list" ? listExitCode : 0, "", "", false))) { GoneWithin = TimeSpan.Zero };

        var result = await adapter.UninstallAsync("Acme.Paint", new YesHelper(), null, CancellationToken.None);

        Assert.Equal(succeeds, result.Succeeded);
        Assert.Contains(expected, result.Summary, StringComparison.Ordinal);
    }

    private sealed class YesHelper : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true, StepResults = [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true, Summary = $"{s.DisplayName} succeeded." })] });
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
