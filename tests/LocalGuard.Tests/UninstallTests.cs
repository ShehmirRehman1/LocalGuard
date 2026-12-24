using System.Diagnostics;
using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Microsoft.Win32;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Everything here works in temporary folders and with invented apps. No real app is uninstalled.</summary>
public sealed class UninstallTests : IDisposable
{
    private const string List = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private static readonly UninstallWaits Quick = new(TimeSpan.FromMilliseconds(5), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(60), TimeSpan.FromMilliseconds(150));
    private readonly string _dir = Directory.CreateTempSubdirectory("lg-uninstall-").FullName;

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var link in Directory.EnumerateDirectories(_dir, "*", SearchOption.AllDirectories).Where(d => File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint)).ToList()) Directory.Delete(link);
        foreach (var file in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(_dir, recursive: true);
    }

    private string Folder(params string[] parts)
    {
        var path = Path.Combine([_dir, .. parts]);
        Directory.CreateDirectory(path);
        File.WriteAllText(Path.Combine(path, "file.txt"), "12345");
        return path;
    }

    // ---- setting aside ----

    private static SetAsideInfo Info(string path, LeftoverKind kind = LeftoverKind.Settings) => new() { AppName = "Acme Paint", Kind = kind, OriginalPath = path, SetAsideUtc = DateTimeOffset.UtcNow, SizeBytes = 5 };

    [Fact]
    public void SetAside_ThenPutBack_RestoresEverything()
    {
        var folder = Folder("Data", "Acme Paint");
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));

        var id = store.SetAside(Info(folder));
        Assert.False(Directory.Exists(folder));
        Assert.Equal((id, folder), (store.List().Single().Id, store.List().Single().Info.OriginalPath));

        Directory.Delete(Path.GetDirectoryName(folder)!); // the maker's folder may be gone meanwhile
        store.PutBack(id);
        Assert.Equal("12345", File.ReadAllText(Path.Combine(folder, "file.txt")));
        Assert.Empty(store.List());
        Assert.Empty(Directory.EnumerateDirectories(store.Root));
    }

    [Fact]
    public void PutBack_NeverReplacesSomethingNewer()
    {
        var folder = Folder("Data", "Acme Paint");
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));
        var id = store.SetAside(Info(folder));
        File.WriteAllText(Path.Combine(Folder("Data", "Acme Paint"), "file.txt"), "new");

        Assert.Throws<IOException>(() => store.PutBack(id));
        Assert.Equal("new", File.ReadAllText(Path.Combine(folder, "file.txt")));
        Assert.Single(store.List());
    }

    [Fact]
    public void FolderInUse_StaysWhereItIs()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Folder("Data", "Acme Paint");
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));
        using (File.Open(Path.Combine(folder, "file.txt"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.ThrowsAny<Exception>(() => store.SetAside(Info(folder)));
        }

        Assert.True(File.Exists(Path.Combine(folder, "file.txt")));
        Assert.Empty(Directory.EnumerateDirectories(store.Root));
    }

    [Fact]
    public void DeleteForGood_NeverFollowsALink()
    {
        if (!OperatingSystem.IsWindows()) return;
        var precious = Folder("Precious");
        var folder = Folder("Data", "Acme Paint");
        Junction(Path.Combine(folder, "link"), precious);
        File.SetAttributes(Path.Combine(folder, "file.txt"), FileAttributes.ReadOnly);
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));

        Assert.Equal(5, SetAsideStore.SizeOf(folder));
        store.DeleteForGood(store.SetAside(Info(folder)));

        Assert.True(File.Exists(Path.Combine(precious, "file.txt")));
        Assert.Empty(Directory.EnumerateDirectories(store.Root));
    }

    [Theory]
    [InlineData("..")]
    [InlineData("0123456789abcdef0123456789abcdef")]
    public void WrongIds_DoNothing(string id)
    {
        var store = new SetAsideStore(Path.Combine(_dir, "Removed"));
        Folder("Removed");
        Assert.Throws<IOException>(() => store.DeleteForGood(id));
        Assert.Throws<IOException>(() => store.PutBack(id));
        Assert.True(File.Exists(Path.Combine(store.Root, "file.txt")));
    }

    [Fact]
    public void RegistrySettings_AreSavedAndPutBackExactly()
    {
        if (!OperatingSystem.IsWindows()) return;
        var name = $"LocalGuard.Tests.{Guid.NewGuid():N}";
        using var root = Registry.CurrentUser.CreateSubKey($@"Software\{name}", writable: true, RegistryOptions.Volatile);
        try
        {
            using (var key = root.CreateSubKey(@"Acme\Paint", writable: true, RegistryOptions.Volatile))
            {
                key.SetValue("", "default");
                key.SetValue("path", "%TEMP%\\x", RegistryValueKind.ExpandString);
                key.SetValue("many", new[] { "a", "", "b" }, RegistryValueKind.MultiString);
                key.SetValue("number", -1, RegistryValueKind.DWord);
                key.SetValue("big", long.MaxValue, RegistryValueKind.QWord);
                key.SetValue("bytes", new byte[] { 0, 255 }, RegistryValueKind.Binary);
                using var inner = key.CreateSubKey("inner", writable: true, RegistryOptions.Volatile);
                inner.SetValue("x", "y");
            }

            var file = Path.Combine(_dir, "settings.json");
            RegistryKeyBackup.MoveToFile(root, @"Acme\Paint", file);
            using (var gone = root.OpenSubKey(@"Acme\Paint")) Assert.Null(gone);

            // Windows allows only volatile keys below a volatile one, so the copy goes to its own key
            using var target = Registry.CurrentUser.CreateSubKey($@"Software\{name}.back");
            RegistryKeyBackup.Restore(target, @"Acme\Paint", file);
            using var back = target.OpenSubKey(@"Acme\Paint")!;
            Assert.Equal("default", back.GetValue(""));
            Assert.Equal("%TEMP%\\x", back.GetValue("path", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            Assert.Equal(RegistryValueKind.ExpandString, back.GetValueKind("path"));
            Assert.Equal(["a", "", "b"], (string[])back.GetValue("many")!);
            Assert.Equal(-1, back.GetValue("number"));
            Assert.Equal(long.MaxValue, back.GetValue("big"));
            Assert.Equal(new byte[] { 0, 255 }, (byte[])back.GetValue("bytes")!);
            using var innerBack = back.OpenSubKey("inner")!;
            Assert.Equal("y", innerBack.GetValue("x"));
            try
            {
                RegistryKeyBackup.Restore(target, @"Acme\Paint", file);
                Assert.Fail("Newer settings were replaced.");
            }
            catch (IOException ex)
            {
                Assert.Contains("not replaced", ex.Message, StringComparison.Ordinal);
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\{name}", throwOnMissingSubKey: false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\{name}.back", throwOnMissingSubKey: false);
        }
    }

    // ---- finding ----

    private LeftoverPlaces Places() => new([Path.Combine(_dir, "Roaming"), Path.Combine(_dir, "Local")], [Path.Combine(_dir, "Local", "Programs")], [Path.Combine(_dir, "PF")], [Path.Combine(_dir, "Menu")], [Path.Combine(_dir, "Menu")]);

    private LeftoverFinder Finder(IRegistryReader? registry = null, Func<string, string?>? link = null) => new(Places(), registry ?? new FakeRegistry(), link ?? (_ => null), NullLocalGuardLogger.Instance);

    private static RemovableApp App(string name, string maker, string? folder = null, string? uninstall = null) => new($@"Machine\{List}\{name}", name, "1.0", maker, folder, uninstall, true);

    [WindowsFact]
    public void Leftovers_AreFoundWithTheRightKind()
    {
        var program = Folder("PF", "Acme", "Paint");
        var settings = Folder("Roaming", "Acme", "Paint");
        Folder("Roaming", "Acme", "Draw");
        Folder("Roaming", "Other");
        var local = Folder("Local", "Acme Paint");
        Folder("Menu", "Acme");
        var link = Path.Combine(_dir, "Menu", "Acme", "Paint.lnk");
        var working = Path.Combine(_dir, "Menu", "Working.lnk");
        File.WriteAllText(link, "x");
        File.WriteAllText(working, "x");
        var registry = new FakeRegistry().Set(RegistryArea.User, @"Software\Acme\Paint", "a", "b").Set(RegistryArea.User, @"Software\Other", "a", "b");

        var found = Finder(registry, l => l == link ? Path.Combine(program, "gone.exe") : Path.Combine(program, "file.txt")).Find(App("Acme Paint", "Acme Inc.", program), []);

        Assert.Equal(
            [(LeftoverKind.ProgramFolder, program, true), (LeftoverKind.Settings, local, false), (LeftoverKind.Settings, settings, false), (LeftoverKind.Shortcut, link, false), (LeftoverKind.RegistrySettings, @"Software\ACME\PAINT", false)],
            found.Select(f => (f.Kind, f.Path, f.NeedsAdmin)));
        Assert.Equal([true, false, false, true, false], found.Select(f => f.IsSafeToSuggest));
        Assert.Equal(5, found[0].SizeBytes);
    }

    [WindowsFact]
    public void FolderInsideALeftover_IsNotListedTwice()
    {
        var bin = Folder("PF", "Acme Paint", "bin");
        Assert.Equal(Path.Combine(_dir, "PF", "Acme Paint"), Assert.Single(Finder().Find(App("Acme Paint", "Acme", bin), [])).Path);
    }

    [Fact]
    public void ALinkIsNeverALeftover()
    {
        if (!OperatingSystem.IsWindows()) return;
        var precious = Folder("Precious");
        Folder("Roaming");
        Junction(Path.Combine(_dir, "Roaming", "Acme Paint"), precious);
        Assert.Empty(Finder().Find(App("Acme Paint", "Acme", Path.Combine(_dir, "Roaming", "Acme Paint")), []));
    }

    [Fact]
    public void AUserFolderWithTheAppsName_IsNeverALeftover()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.DoesNotContain(Finder().Find(App(Path.GetFileName(profile), "Acme", profile), []), l => l.Path.Equals(profile, StringComparison.OrdinalIgnoreCase));
    }

    // ---- running an uninstaller ----

    private sealed class FakeProcess(StartResult start, params Action?[] steps) : IProgramRun
    {
        private int _step;
        public StartResult Start(ProgramCommand command) => start;

        public bool IsRunning()
        {
            if (_step >= steps.Length) return false;
            steps[_step++]?.Invoke();
            return true;
        }
    }

    private sealed class ChangingRegistry(Func<IRegistryReader> current) : IRegistryReader
    {
        public object? GetValue(RegistryArea area, string path, string name) => current().GetValue(area, path, name);
        public IReadOnlyList<string> GetValueNames(RegistryArea area, string path) => current().GetValueNames(area, path);
        public IReadOnlyList<string> GetSubKeyNames(RegistryArea area, string path) => current().GetSubKeyNames(area, path);
    }

    private static FakeRegistry WithPaint() => new FakeRegistry().Set(RegistryArea.Machine, $@"{List}\PAINT", "DisplayName", "Acme Paint").Set(RegistryArea.Machine, $@"{List}\PAINT", "DisplayVersion", "1.0");

    [Fact]
    public async Task Uninstall_CountsOnlyWhenTheAppIsGone()
    {
        IRegistryReader registry = WithPaint();
        var app = InstalledPrograms.Read(registry).Single();
        var command = new ProgramCommand("x.exe", "");
        ProgramUninstaller With(FakeProcess process) => new(new ChangingRegistry(() => registry), () => process, Quick, NullLocalGuardLogger.Instance);
        var endless = Enumerable.Repeat<Action?>(null, 100_000).ToArray();

        Assert.Equal(UninstallOutcome.Cancelled, (await With(new FakeProcess(StartResult.Cancelled)).RunAsync(app, command, TestContext.Current.CancellationToken)).Outcome);
        Assert.Equal(UninstallOutcome.CouldNotStart, (await With(new FakeProcess(StartResult.Failed)).RunAsync(app, command, TestContext.Current.CancellationToken)).Outcome);
        Assert.Equal(UninstallOutcome.StillInstalled, (await With(new FakeProcess(StartResult.Started, null, null)).RunAsync(app, command, TestContext.Current.CancellationToken)).Outcome);
        Assert.Equal(UninstallOutcome.StillRunning, (await With(new FakeProcess(StartResult.Started, endless)).RunAsync(app, command, TestContext.Current.CancellationToken)).Outcome);

        // The app goes, but a feedback page stays open
        var steps = endless.ToArray();
        steps[2] = () => registry = new FakeRegistry();
        Assert.Equal(UninstallOutcome.Removed, (await With(new FakeProcess(StartResult.Started, steps)).RunAsync(app, command, TestContext.Current.CancellationToken)).Outcome);
    }

    [WindowsFact]
    public async Task Service_FindsNothingWhileTheAppIsInstalled_AndSetsAsideAfterwards()
    {
        IRegistryReader registry = WithPaint();
        var live = new ChangingRegistry(() => registry);
        var db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        db.Initialize();
        var broker = new RecordingBroker();
        var service = new UninstallService(broker, db, live, new ProgramUninstaller(live, () => new FakeProcess(StartResult.Started), Quick, NullLocalGuardLogger.Instance), Finder(live), new SetAsideStore(Path.Combine(_dir, "Removed")), new SetAsideStore(Path.Combine(_dir, "PF", "Shared")));
        Assert.Null(await service.FindEntryAsync(new InstalledApplication { Name = "Acme Paint", Version = "1.0", Source = "MicrosoftStore", PackageId = "Acme.Paint_8wekyb3d8bbwe" })); // a Store app is never the desktop app of the same name
        var entry = (await service.FindEntryAsync(new InstalledApplication { Name = "Acme Paint", Version = "1.0", Source = "WindowsRegistry", PackageId = "paint" }))!;
        var settings = Folder("Roaming", "Acme Paint");
        var program = Folder("PF", "Acme Paint");

        Assert.Empty(await service.FindLeftoversAsync(entry, []));
        registry = new FakeRegistry();
        var found = await service.FindLeftoversAsync(entry, []);
        Assert.Equal([program, settings], found.Select(f => f.Path));
        Assert.Empty(await service.FindLeftoversAsync(entry, [new InstalledApplication { Name = "Acme Paint", Source = "Scoop" }]));

        var report = await service.SetAsideAsync(found);
        Assert.Equal((2, 0), (report.Done, report.Problems.Count));
        Assert.Equal((BrokerActionId.SetAsideProgramFolder, program), (broker.Steps.Single().Action, broker.Steps.Single().TargetId));
        Assert.False(Directory.Exists(settings));

        var item = Assert.Single(await service.ListSetAsideAsync());
        Assert.Null(await service.PutBackAsync(item));
        Assert.True(Directory.Exists(settings));
        Assert.Contains("no longer there", await service.PutBackAsync(item), StringComparison.Ordinal);

        broker.Answers = false;
        Assert.Single((await service.SetAsideAsync([found[0]])).Problems);
    }

    private sealed class RecordingBroker : IBrokerClient
    {
        public List<BrokerBatchStep> Steps { get; } = [];
        public bool Answers { get; set; } = true;
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<BrokerBatchResult> ExecuteBatchAsync(BrokerBatchRequest request, Action<BrokerStreamEvent>? onStreamEvent, CancellationToken cancellationToken)
        {
            Steps.AddRange(request.Steps);
            return Task.FromResult(new BrokerBatchResult { StepResults = Answers ? [.. request.Steps.Select(s => new BrokerStepResult { StepId = s.StepId, Succeeded = true })] : [] });
        }
    }

    [WindowsFact]
    public async Task Page_MovesOnlyWhatIsTicked_AndSaysWhatFailed()
    {
        IRegistryReader registry = new FakeRegistry();
        var db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
        db.Initialize();
        var broker = new RecordingBroker();
        var service = new UninstallService(broker, db, registry, new ProgramUninstaller(registry, () => new FakeProcess(StartResult.Started), Quick, NullLocalGuardLogger.Instance), Finder(registry), new SetAsideStore(Path.Combine(_dir, "Removed")), new SetAsideStore(Path.Combine(_dir, "PF", "Shared")));
        var settings = Folder("Roaming", "Acme Paint");
        Folder("PF", "Acme Paint");
        var agrees = false;
        var specs = new List<ActionConfirmationSpec>();
        var messages = new List<string>();
        var page = new LeftoversViewModel(service, s => { specs.Add(s); return Task.FromResult(agrees); }, () => true, () => { }, (m, _) => messages.Add(m), () => { });

        Assert.Equal(2, await page.LookForAsync([App("Acme Paint", "Acme")], []));
        Assert.Equal([true, false], page.Found.Select(f => f.IsChosen));
        await page.MoveAsideCommand.ExecuteAsync(null);
        Assert.Empty(broker.Steps);
        Assert.DoesNotContain(settings, specs[0].WhatChanges, StringComparison.Ordinal);

        agrees = true;
        broker.Answers = false;
        await page.MoveAsideCommand.ExecuteAsync(null);
        Assert.Equal(2, page.Found.Count);
        Assert.Contains("1 not", messages[^1], StringComparison.Ordinal);

        page.Found[0].IsChosen = false;
        page.Found[1].IsChosen = true;
        await page.MoveAsideCommand.ExecuteAsync(null);
        Assert.False(Directory.Exists(settings));
        Assert.Single(page.Found);
        await page.PutBackCommand.ExecuteAsync(Assert.Single(page.SetAside));
        Assert.True(Directory.Exists(settings));
        Assert.Empty(page.SetAside);
    }

    // ---- the administrator helper ----

    private ProgramFolderActions Helper(params string[] used) => new([Path.Combine(_dir, "PF")], () => used);

    [Fact]
    public void Helper_MovesAsideAndBack()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Folder("PF", "Acme", "Paint");
        Assert.True(Helper().Execute(BrokerActionId.SetAsideProgramFolder, folder).Succeeded);
        Assert.False(Directory.Exists(folder));

        var store = new SetAsideStore(Path.Combine(_dir, "PF", ProgramFolderRules.SetAsideFolderName));
        var id = store.List().Single().Id;
        Assert.True(Helper().Execute(BrokerActionId.PutBackProgramFolder, id).Succeeded);
        Assert.True(File.Exists(Path.Combine(folder, "file.txt")));

        Assert.True(Helper().Execute(BrokerActionId.SetAsideProgramFolder, folder).Succeeded);
        Folder("PF", "Acme", "Paint");
        Assert.False(Helper().Execute(BrokerActionId.PutBackProgramFolder, store.List().Single().Id).Succeeded);
        Assert.True(Helper().Execute(BrokerActionId.DeleteSetAsideFolder, store.List().Single().Id).Succeeded);
        Assert.Empty(store.List());
    }

    [Fact]
    public void Helper_RefusesUsedFoldersAndLinks()
    {
        if (!OperatingSystem.IsWindows()) return;
        var folder = Folder("PF", "Acme", "Paint");
        Assert.False(Helper(Path.Combine(folder, "service.exe")).Execute(BrokerActionId.SetAsideProgramFolder, folder).Succeeded);

        var system = Folder("System", "Paint");
        Junction(Path.Combine(_dir, "PF", "Evil"), Path.Combine(_dir, "System"));
        Assert.False(Helper().Execute(BrokerActionId.SetAsideProgramFolder, Path.Combine(_dir, "PF", "Evil", "Paint")).Succeeded);
        Assert.True(Directory.Exists(folder));
        Assert.True(Directory.Exists(system));
    }

    [Fact]
    public void CheckedMove_SeesThroughLinksOnBothSides()
    {
        if (!OperatingSystem.IsWindows()) return;
        var real = Folder("Real", "Paint");
        Junction(Path.Combine(_dir, "Link"), Path.Combine(_dir, "Real"));

        Assert.Throws<IOException>(() => CheckedFolderMove.Move(Path.Combine(_dir, "Link", "Paint"), Path.Combine(_dir, "Out")));
        Assert.Throws<IOException>(() => CheckedFolderMove.Move(real, Path.Combine(_dir, "Link", "Moved")));
        Assert.True(File.Exists(Path.Combine(real, "file.txt")));

        CheckedFolderMove.Move(real, Path.Combine(_dir, "Out"));
        Assert.True(File.Exists(Path.Combine(_dir, "Out", "file.txt")));
    }

    [Theory]
    [InlineData(BrokerActionId.SetAsideProgramFolder, @"C:\Windows\System32", null)]
    [InlineData(BrokerActionId.SetAsideProgramFolder, null, null)]
    [InlineData(BrokerActionId.PutBackProgramFolder, @"..\..\x", null)]
    [InlineData(BrokerActionId.DeleteSetAsideFolder, "", null)]
    [InlineData(BrokerActionId.DeleteSetAsideFolder, "0123456789abcdef0123456789abcdef", "1.0")]
    public void Broker_RefusesWrongRequests(BrokerActionId action, string? target, string? version) =>
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = action, TargetId = target, TargetVersion = version }).IsValid);

    [WindowsTheory]
    [InlineData("\"C:\\Acme\\un.exe\" /x", @"C:\Acme\un.exe")]
    [InlineData(@"C:\Acme Tools\un.exe /x", @"C:\Acme Tools\un.exe")]
    [InlineData(@"\??\C:\Acme\a.sys", @"C:\Acme\a.sys")]
    [InlineData(@"C:\Acme\icon.ico,0", @"C:\Acme\icon.ico,0")]
    [InlineData(@"system32\a.sys", null)]
    [InlineData("", null)]
    public void PathsInTheRegistry_AreRead(string text, string? expected) => Assert.Equal(expected, ProgramFolderRules.PathIn(text));

    private static void Junction(string link, string target)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), ["/c", "mklink", "/J", link, target]) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }
}
