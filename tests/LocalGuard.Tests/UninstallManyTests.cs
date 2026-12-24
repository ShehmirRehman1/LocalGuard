using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Several apps are uninstalled one after the other, after one question. No real app is uninstalled here.</summary>
public sealed class UninstallManyTests : IDisposable
{
    private const string List = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private static readonly UninstallWaits Quick = new(TimeSpan.FromMilliseconds(5), TimeSpan.FromMilliseconds(30), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(400));
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-uninstall-many-").FullName;
    private readonly LocalGuardDb _db;
    private readonly PretendWindows _windows = new();
    private readonly OpenProgram _open = new();
    private readonly List<ActionConfirmationSpec> _asked = [];
    private readonly List<(string Text, ToastSeverity Severity)> _said = [];
    private readonly ApplicationsViewModel _page;
    private bool _agrees = true;
    private int _scans;

    public UninstallManyTests()
    {
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        _db.Initialize();
        var helper = new NoHelper();
        var service = new UninstallService(helper, _db, _windows, new ProgramUninstaller(_windows, () => new Run(_windows), Quick, NullLocalGuardLogger.Instance),
            new LeftoverFinder(new LeftoverPlaces([], [Path.Combine(_dir, "Programs")], [], [], []), _windows, _ => null, NullLocalGuardLogger.Instance),
            new SetAsideStore(Path.Combine(_dir, "Own")), new SetAsideStore(Path.Combine(_dir, "Shared")), (id, _) => Task.FromResult<string?>($@"Machine\{List}\{id}"));
        var adapters = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
        _page = new ApplicationsViewModel(adapters, (_, _, _) => Task.CompletedTask, new MaintenanceExecutionService(helper, adapters, _db, openApps: _open), _db,
            (_, _, _, _) => Task.FromResult(_agrees), () => true, () => { }, () => { _scans++; return Task.CompletedTask; }, _ => { }, () => { },
            onConfirmSpec: spec => { _asked.Add(spec); return Task.FromResult(_agrees); }, onNotify: (text, severity) => _said.Add((text, severity)), uninstaller: service);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, recursive: true);
    }

    /// <summary>An app with its own folder and uninstaller. Quiet ones look like Inno Setup.</summary>
    private InstalledApplication Install(string name, bool isQuiet = true)
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "Programs", name)).FullName;
        var program = Path.Combine(folder, isQuiet ? "unins000.exe" : "remove.exe");
        File.WriteAllText(program, "x");
        if (isQuiet) File.WriteAllText(Path.ChangeExtension(program, ".dat"), "x");
        _windows.Add(name, $"\"{program}\"", folder);
        return new InstalledApplication { Name = name, PackageId = name, Version = "1.0", Source = "WindowsRegistry" };
    }

    private Task UninstallAsync(params InstalledApplication[] apps)
    {
        _page.UpdateFromSnapshot(new DeviceScanSnapshot { SoftwareInventory = new SoftwareInventory { Applications = [.. apps] } });
        foreach (var row in _page.FilteredApplications) row.IsChosen = true;
        return _page.UninstallChosenCommand.ExecuteAsync(null);
    }

    [WindowsFact]
    public async Task OneQuestionNamesEveryApp_AndEachIsRemovedQuietly_OneAfterTheOther()
    {
        await UninstallAsync(Install("Paint"), Install("Notes"), Install("Radio", isQuiet: false));

        var question = Assert.Single(_asked);
        Assert.Equal("Uninstall 3 Apps", question.Title);
        Assert.True(question.IsDestructive);
        Assert.Contains("Paint", question.WhatChanges, StringComparison.Ordinal);
        Assert.Contains("Radio (shows its own window)", question.WhatChanges, StringComparison.Ordinal);
        Assert.DoesNotContain("Notes (", question.WhatChanges, StringComparison.Ordinal);
        // The one with a window comes first, so nobody has to wait for it
        Assert.Equal(["remove.exe", "unins000.exe /SILENT /SUPPRESSMSGBOXES /NORESTART", "unins000.exe /SILENT /SUPPRESSMSGBOXES /NORESTART"], _windows.Started);
        Assert.Equal(ToastSeverity.Success, _said[^1].Severity);
        Assert.Equal(1, _scans);
        Assert.Equal(3, _db.GetRecentAuditEvents().Count(a => a.Result == "Succeeded"));
    }

    [WindowsFact]
    public async Task WithoutYes_NothingStarts()
    {
        _agrees = false;
        await UninstallAsync(Install("Paint"), Install("Notes"));

        Assert.Empty(_windows.Started);
    }

    [WindowsFact]
    public async Task WhatWasLeftBehind_IsListedForAllOfThem()
    {
        await UninstallAsync(Install("Paint"), Install("Notes"));

        Assert.Equal(["Notes", "Paint"], _page.Leftovers!.Found.Select(f => f.Leftover.AppName).Order(StringComparer.Ordinal));
        Assert.Equal("Leftovers", _page.ActiveSubView);
    }

    [WindowsFact]
    public async Task WhenOneFails_TheOthersGoOn_AndTheMessageNamesIt()
    {
        _windows.Refuses.Add("Paint");
        await UninstallAsync(Install("Paint"), Install("Notes"));

        Assert.Equal(2, _windows.Started.Count);
        Assert.Equal(ToastSeverity.Warning, _said[^1].Severity);
        Assert.Contains("1 of 2", _said[^1].Text, StringComparison.Ordinal);
        Assert.Contains("Paint is still installed", _said[^1].Text, StringComparison.Ordinal);
    }

    /// <summary>Two uninstallers at once can damage each other's work.</summary>
    [WindowsFact]
    public async Task WhileAnUninstallerIsStillOpen_TheNextOneIsNotStarted()
    {
        _windows.Hangs.Add("Paint");
        await UninstallAsync(Install("Paint"), Install("Notes"));

        Assert.Single(_windows.Started);
        Assert.Contains("Notes was not started", _said[^1].Text, StringComparison.Ordinal);
    }

    [WindowsTheory]
    [InlineData(true, 1)]
    [InlineData(false, 0)] // perhaps it asks about unsaved work
    public async Task AnOpenAppIsAskedToCloseFirst_AndStaysWhenItDoesNot(bool closes, int started)
    {
        var app = Install("Paint");
        _open.Folder = Path.Combine(_dir, "Programs", "Paint");
        _open.Closes = closes;

        await UninstallAsync(app);

        Assert.Equal(1, _open.Asked);
        Assert.Equal(started, _windows.Started.Count);
        if (!closes) Assert.Contains("Paint is still open", _said[^1].Text, StringComparison.Ordinal);
    }

    /// <summary>The same app is often in the list of Windows and in the list of WinGet.</summary>
    [WindowsFact]
    public async Task AnAppThatIsListedTwice_IsUninstalledOnce()
    {
        await UninstallAsync(Install("Paint"), new InstalledApplication { Name = "Paint", PackageId = "Paint", Version = "1.0", Source = "WinGet" });

        Assert.Equal("Uninstall Paint", Assert.Single(_asked).Title);
        Assert.Single(_windows.Started);
    }

    [WindowsFact]
    public async Task AnAppWithoutAUsableUninstaller_IsNamedAndLeftAlone()
    {
        _windows.Add("Odd", "cmd.exe /c del everything", null);
        await UninstallAsync(Install("Paint"), new InstalledApplication { Name = "Odd", PackageId = "Odd", Version = "1.0", Source = "WindowsRegistry" });

        Assert.Contains("Not possible here: Odd", Assert.Single(_asked).WhatChanges, StringComparison.Ordinal);
        Assert.Single(_windows.Started);
    }

    [WindowsFact]
    public async Task Canceling_StopsTheWaiting_AndTheRest()
    {
        _windows.Hangs.Add("Paint");
        _windows.OnStart = _page.StopUninstalling;
        await UninstallAsync(Install("Paint"), Install("Notes"));

        Assert.Single(_windows.Started);
        Assert.Contains("may still be open", _said[^1].Text, StringComparison.Ordinal);
    }

    [WindowsFact]
    public void TicksSurviveASearch_AndTheButtonCountsThem()
    {
        _page.UpdateFromSnapshot(new DeviceScanSnapshot { SoftwareInventory = new SoftwareInventory { Applications = [Install("Paint"), Install("Notes")] } });
        Assert.False(_page.HasChosenApps);
        _page.FilteredApplications.Single(r => r.App.Name == "Paint").IsChosen = true;
        _page.AppSearchQuery = "Notes";
        _page.FilteredApplications.Single().IsChosen = true;

        Assert.True(_page.HasChosenApps);
        Assert.Equal("Uninstall Ticked… (2)", _page.UninstallChosenLabel);
    }

    // ---- when an uninstaller can run without questions ----

    [Theory]
    [InlineData(@"C:\Windows\System32\msiexec.exe", "/X{1}", null, @"C:\Windows\System32\msiexec.exe /X{1} /passive /norestart")]
    [InlineData(@"D:\Paint\msiexec.exe", "/X{1}", null, null)] // only a program with the same name
    [InlineData(@"D:\Paint\unins000.exe", "", null, @"D:\Paint\unins000.exe /SILENT /SUPPRESSMSGBOXES /NORESTART")]
    [InlineData(@"D:\Other\unins000.exe", "", null, null)] // the data file of Inno Setup is missing
    [InlineData(@"D:\Paint\nsis.exe", "/user", null, @"D:\Paint\nsis.exe /user /S")]
    [InlineData(@"D:\Paint\own.exe", "", @"""D:\Paint\own.exe"" --quiet", @"D:\Paint\own.exe --quiet")]
    [InlineData(@"D:\Paint\own.exe", "", "powershell -enc AAAA", null)]
    [InlineData(@"D:\Paint\own.exe", "", null, null)]
    public void AnUninstallerRunsQuietly_OnlyWhenItsKindIsCertain(string program, string arguments, string? registered, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        var app = new RemovableApp("k", "Paint", "1", "Acme", null, null, true, QuietUninstallText: registered);

        var command = QuietUninstall.Of(app, new ProgramCommand(program, arguments), @"C:\Windows\System32", f => f.StartsWith(@"D:\Paint\", StringComparison.Ordinal), f => f.EndsWith("nsis.exe", StringComparison.Ordinal));

        Assert.Equal(expected, command is null ? null : $"{command.Program} {command.Arguments}");
    }

    /// <summary>Windows as far as these tests need it: a list of apps, and uninstallers that take them off.</summary>
    private sealed class PretendWindows : IRegistryReader
    {
        private readonly Dictionary<string, (string Command, string? Folder)> _apps = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Started { get; } = [];
        public HashSet<string> Refuses { get; } = [];
        public HashSet<string> Hangs { get; } = [];
        public Action? OnStart { get; set; }

        public void Add(string name, string command, string? folder) => _apps[name] = (command, folder);

        public bool Uninstall(ProgramCommand command)
        {
            Started.Add($"{Path.GetFileName(command.Program)} {command.Arguments}".Trim());
            var name = _apps.Single(a => a.Value.Command.Contains(command.Program, StringComparison.OrdinalIgnoreCase)).Key;
            OnStart?.Invoke();
            if (Hangs.Contains(name)) return true;
            if (!Refuses.Contains(name)) _apps.Remove(name);
            return false;
        }

        public object? GetValue(RegistryArea area, string path, string name) => area == RegistryArea.Machine && path.StartsWith($@"{List}\", StringComparison.Ordinal) && _apps.TryGetValue(path[(List.Length + 1)..], out var app)
            ? name switch { "DisplayName" => path[(List.Length + 1)..], "DisplayVersion" => "1.0", "UninstallString" => app.Command, "InstallLocation" => app.Folder, _ => null }
            : null;

        public IReadOnlyList<string> GetValueNames(RegistryArea area, string path) => [];
        public IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path) => area == RegistryArea.Machine && path == List ? [.. _apps.Keys] : [];
    }

    private sealed class Run(PretendWindows windows) : IProgramRun
    {
        private bool _hangs;

        public StartResult Start(ProgramCommand command)
        {
            _hangs = windows.Uninstall(command);
            return StartResult.Started;
        }

        public bool IsRunning() => _hangs;
    }

    private sealed class OpenProgram : IOpenApps
    {
        public string? Folder { get; set; }
        public bool Closes { get; set; }
        public int Asked { get; private set; }

        public IReadOnlyList<OpenApp> Find(string folder) => folder == Folder ? [new OpenApp("a.exe", 1, DateTimeOffset.UtcNow, HasWindow: true)] : [];

        public Task<bool> CloseAsync(IReadOnlyList<OpenApp> apps, CancellationToken ct)
        {
            Asked++;
            return Task.FromResult(Closes);
        }

        public OpenOutcome Reopen(OpenApp app) => throw new NotSupportedException();
    }

    private sealed class NoHelper : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}
