using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Uninstall;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Apps. No real app is touched.</summary>
public sealed class AppsPagesTests : IDisposable
{
    private readonly PageStage _stage = Make();

    public void Dispose() => _stage.Dispose();

    private static PageStage Make() => new(Service, new Manager("WinGet"), new Manager("npm"), new Manager("scoop"));

    private static UninstallService Service(LocalGuardDb db, string dir)
    {
        var registry = new FakeRegistry();
        return new UninstallService(new AppTestEnv.StubBrokerClient(), db, registry, new ProgramUninstaller(registry, () => throw new NotSupportedException(), new UninstallWaits(TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero), NullLocalGuardLogger.Instance),
            new LeftoverFinder(new LeftoverPlaces([Path.Combine(dir, "Roaming")], [Path.Combine(dir, "Programs")], [], [], []), registry, _ => null, NullLocalGuardLogger.Instance),
            new SetAsideStore(Path.Combine(dir, "Own")), new SetAsideStore(Path.Combine(dir, "Shared")), (_, _) => Task.FromResult<string?>(null));
    }

    private static InstalledApplication App(string name, string source, string version = "1.0") => new() { Name = name, PackageId = name, Source = source, Version = version, Publisher = $"{name} Ltd" };

    internal static DeviceScanSnapshot Scan(string dir)
    {
        var (first, second) = (App("Git", "WinGet"), App("Git", "scoop", "0.9"));
        var here = App("Papyrus", "WinGet");
        here.InstallLocation = dir;
        return new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory
            {
                Applications = [first, second, here, App("Quill", "WindowsRegistry"), App("tool", "npm"), .. Enumerable.Range(1, 12).Select(i => App($"Zed {i:00}", "WinGet"))],
                Overlaps =
                [
                    new SoftwareOverlap { CanonicalId = "git", DisplayName = "Git", IsConflict = true, Installations = [first, second], Explanation = "Both put a git command in PATH.", Recommendation = "Keep one." },
                    new SoftwareOverlap { CanonicalId = "zed", DisplayName = "Zed", Installations = [App("Zed 01", "WinGet"), App("Zed 02", "WinGet")], Explanation = "Two versions side by side." }
                ],
                DetectedManagers = ["WinGet", "npm"],
                WslDistros = [new WslDistroInfo { Name = "Ubuntu", State = "Running", Version = "2", IsDefault = true }],
                AiWorkspace = new AiWorkspaceInfo
                {
                    DetectedTools = [new AiToolInfo { Name = "Helper", Command = "helper", ResolvedPath = Path.Combine(dir, "helper.exe"), Version = "1.2", Manager = "npm" }],
                    McpServers = [new McpServerInfo { Name = "files", SourceConfig = "Editor", FilePath = Path.Combine(dir, "mcp.json"), Command = "node", ArgCount = 2, EnvVarCount = 1 }, new McpServerInfo { Name = "web", SourceConfig = "Shell", FilePath = Path.Combine(dir, "mcp.toml"), IsEnabled = false }],
                    DirectoryBloat = [new AiDirectoryBloatItem { Name = "Models", Path = dir, SizeMb = 2048, FileCount = 7 }], SkillAndPluginDirs = [dir]
                }
            },
            AdapterDiagnostics =
            [
                new AdapterHealthRecord { AdapterId = "npm", Phase = "Discover", Succeeded = true, ItemCount = 1, DurationMs = 1200 },
                new AdapterHealthRecord { AdapterId = "npm", Phase = "CheckOutdated", Succeeded = false, ErrorMessage = "The server did not answer." }
            ],
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true, PendingUpdates = [new PendingUpdateItem { Name = "Papyrus", Id = "Papyrus", Source = "WinGet", CurrentVersion = "1.0", AvailableVersion = "2.0" }],
                Uncovered = [new UncoveredApp { Name = "Quill", Version = "1.0" }]
            },
            Coverage = new ScanCoverage { Checks = [new CheckRecord { Id = "software.inventory", Title = "Installed apps", Outcome = CheckOutcome.Ok }] }
        };
    }

    /// <summary>Two leftovers of an app that is gone: its folder and its settings.</summary>
    private static async Task LeaveBehindAsync(PageStage stage)
    {
        foreach (var place in new[] { "Programs", "Roaming" }) await File.WriteAllTextAsync(Path.Combine(Directory.CreateDirectory(Path.Combine(stage.Dir, place, "Acme Paint")).FullName, "file.txt"), "x");
        Assert.Equal(2, await stage.Apps.Leftovers.LookForAsync([new RemovableApp("k", "Acme Paint", "1", "Acme", null, null, false)], []));
    }

    /// <summary>Every page in every state, for the test of the guide.</summary>
    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = Make();
        List<Page> pages = [stage.At("apps")];
        stage.Show(Scan(stage.Dir));
        await LeaveBehindAsync(stage);
        pages.AddRange(PageCrawler.Crawl(stage.AppsPages, "apps").Values);
        stage.Agrees = true;
        await stage.Apps.Leftovers.MoveAsideAsync();
        pages.AddRange(PageCrawler.Crawl(stage.AppsPages, "apps").Values);
        stage.At("apps/all").Button(ButtonNames.Select)!.Command.Execute(null);
        ((TickRow)stage.At("apps/all").Row("Quill")!).IsTicked = true;
        pages.Add(stage.At("apps/all"));
        return pages;
    }).GetAwaiter().GetResult();

    [WindowsFact]
    public async Task EveryPageThatAppsLinksTo_IsThere()
    {
        _stage.Show(Scan(_stage.Dir));
        await LeaveBehindAsync(_stage);
        var pages = PageCrawler.Crawl(_stage.AppsPages, "apps");

        Assert.True(pages.Count > 25, string.Join(", ", pages.Keys));
        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Apps).Tabs, tab => Assert.Contains($"apps/{tab.Key}", pages.Keys));
    }

    [Fact]
    public void TheHub_CountsAppsWithoutPackages_AndNamesWhatIsWorthALook()
    {
        Assert.Equal("Not looked yet", _stage.At("apps").Title);
        _stage.Show(Scan(_stage.Dir));
        var hub = _stage.At("apps");

        Assert.Equal("16 apps", hub.Title); // the npm package is not an app
        Assert.Equal(["Git is installed twice"], hub.Groups[0].Visible.Select(r => r.Title));
        Assert.Equal(("2 package managers", "1", "2"), (hub.Row(TabNames.DeveloperTools)!.Value, hub.Row(TabNames.AiTools)!.Value, hub.Row(TabNames.Duplicates)!.Value));
    }

    [Fact]
    public void AListThatIsNotComplete_SaysSo()
    {
        var scan = Scan(_stage.Dir);
        scan.SoftwareInventory.Overlaps = [];
        scan.Coverage = new ScanCoverage { Checks = [.. ScanCheckCatalog.All.Where(c => c.Facts.Any(f => f.StartsWith("SoftwareInventory", StringComparison.Ordinal))).Select(c => new CheckRecord { Id = c.Id, Title = c.Title, Outcome = CheckOutcome.CouldNotCheck, Reason = "Access denied." })] };
        _stage.Show(scan);

        Assert.StartsWith("The list may not be complete.", _stage.At("apps").Lead, StringComparison.Ordinal);
        Assert.Equal("Not fully checked", _stage.At("apps").Row(TabNames.Duplicates)!.Value);
        Assert.StartsWith("This could not be fully checked.", _stage.At("apps/twice").Lead, StringComparison.Ordinal);
    }

    [Fact]
    public void TheSearch_FindsAppsAndPackages_AndStaysTheSameField()
    {
        _stage.Show(Scan(_stage.Dir));
        var hub = _stage.At("apps");
        hub.Search!.Text = "tool";
        var found = _stage.At("apps");

        Assert.Same(hub.Search, found.Search);
        Assert.Equal(("Developer packages", "tool"), (found.Groups.Single().Heading, found.Groups.Single().Visible.Single().Title));
        hub.Search.Text = "pap ltd"; // every word, also from the maker
        Assert.Equal(["Papyrus"], _stage.At("apps/all").Groups.SelectMany(g => g.Visible).Select(r => r.Title));
        hub.Search.Text = null!; // what a cleared field can hand over
        Assert.Equal("16 apps", _stage.At("apps").Title);
        Assert.True(_stage.At("apps").Groups.Count > 1);
        hub.Search.Text = "nothing like this";
        Assert.Equal("No app has this name.", _stage.At("apps").Groups.Single().Visible.Single().Title);
    }

    [Fact]
    public void AllApps_ShowUpdatesOnTop_AndThenEachSource()
    {
        _stage.Show(Scan(_stage.Dir));
        var page = _stage.At("apps/all");

        Assert.Equal(("Update ready", "1"), (page.Groups[0].Heading, page.Groups[0].Detail));
        Assert.Equal("2.0", page.Row("Papyrus")!.Value);
        Assert.Equal(["WinGet 13", "Its own installer 1", "scoop 1"], page.Groups.Skip(1).Select(g => $"{g.Heading} {g.Detail}"));
    }

    [Fact]
    public async Task SelectedApps_AreCountedOverASearch_AndUninstalledTogether()
    {
        _stage.Show(Scan(_stage.Dir));
        _stage.At("apps/all").Button(ButtonNames.Select)!.Command.Execute(null);
        ((TickRow)_stage.At("apps/all").Row("Papyrus")!).IsTicked = true;
        _stage.At("apps/all").Search!.Text = "Quill";
        ((TickRow)_stage.At("apps/all").Row("Quill")!).IsTicked = true;
        var button = _stage.At("apps/all").Buttons.Single(b => b.Text == "Uninstall Selected (2)");

        Assert.True(button.IsDanger);
        await button.Command.ExecuteAsync(null);
        Assert.Contains(_stage.Asked!.Lists.SelectMany(l => l.Things), t => t.Name.Contains("Papyrus", StringComparison.Ordinal));
        Assert.NotNull(_stage.At("apps/all").Button(ButtonNames.Select));
    }

    [Fact]
    public void TheRuleOfAnInstalledApp_IsTheOneUnderUpdates()
    {
        _stage.Show(Scan(_stage.Dir));
        ((ChoiceRow)_stage.At("apps/app/WinGet:Papyrus").Row(ButtonNames.UpdateThisApp)!).Chosen = "Stay at 1.0";

        Assert.Equal("Stays at 1.0", _stage.At("settings/rules").Row("Papyrus")!.Value);
        Assert.Null(_stage.At("apps/app/WinGet:Papyrus").Button(ButtonNames.Update));
    }

    [Fact]
    public async Task OfTwoCopies_TheOneThatGetsUpdatesStays()
    {
        _stage.Show(Scan(_stage.Dir));
        var page = _stage.At("apps/copies/git");
        var rows = page.Groups[0].Visible.ToList();

        Assert.Equal((("Keep", true), (string.Empty, false)), ((rows[0].Value, rows[0].Button is null), (rows[1].Value, rows[1].Button is null)));
        await rows[1].Button!.Command.ExecuteAsync(null);
        Assert.Equal("Uninstall Git?", _stage.Asked!.Title);
        Assert.StartsWith("scoop", _stage.Asked.Target, StringComparison.Ordinal);
    }

    [WindowsFact]
    public async Task Leftovers_AreMovedAside_AndCanComeBackOrGo()
    {
        await LeaveBehindAsync(_stage);
        var page = _stage.At("apps/left");
        Assert.Equal([true, false], page.Groups[0].Visible.Cast<TickRow>().Select(r => r.IsTicked)); // settings can hold something of the person
        await page.Buttons.Single().Command.ExecuteAsync(null);
        Assert.Equal(2, _stage.Apps.Leftovers.Found.Count);

        _stage.Agrees = true;
        await _stage.At("apps/left").Buttons.Single(b => b.Text == "Move Aside (1)").Command.ExecuteAsync(null);
        var id = _stage.Apps.Leftovers.SetAside.Single().Id;
        Assert.Equal([ButtonNames.PutBack, ButtonNames.DeleteForGood], _stage.At($"apps/aside/{id}").Buttons.Select(b => b.Text));
        await _stage.At($"apps/aside/{id}").Button(ButtonNames.PutBack)!.Command.ExecuteAsync(null);
        Assert.True(File.Exists(Path.Combine(_stage.Dir, "Programs", "Acme Paint", "file.txt")));
        Assert.Equal("It is no longer here", _stage.At($"apps/aside/{id}").Title);
    }

    [Fact]
    public async Task AServer_IsSwitchedAfterAQuestion_AndTheSwitchSpringsBackOnNo()
    {
        _stage.Show(Scan(_stage.Dir));
        var file = Path.Combine(_stage.Dir, "mcp.json");
        await File.WriteAllTextAsync(file, """{"mcpServers":{"files":{"command":"node"}}}""", TestContext.Current.CancellationToken);
        var redrawn = 0;
        _stage.AppsPages.Changed += (_, _) => redrawn++;

        ((SwitchRow)_stage.At("apps/server/Editor|files").Row(ButtonNames.ToggleAiServer)!).IsOn = false;
        Assert.NotEqual(0, redrawn); // lists that finish loading at this moment redraw it too
        Assert.True(((SwitchRow)_stage.At("apps/server/Editor|files").Row(ButtonNames.ToggleAiServer)!).IsOn);

        _stage.Agrees = true;
        ((SwitchRow)_stage.At("apps/server/Editor|files").Row(ButtonNames.ToggleAiServer)!).IsOn = false;
        Assert.Contains("_disabledMcpServers", await File.ReadAllTextAsync(file, TestContext.Current.CancellationToken), StringComparison.Ordinal);
        Assert.IsNotType<SwitchRow>(_stage.At("apps/server/Shell|web").Row(ButtonNames.ToggleAiServer)); // that kind of file is only read
    }

    [Fact]
    public async Task PackageManagers_SayWhatTheyAnswered_AndLinuxIsUpdated()
    {
        _stage.Show(Scan(_stage.Dir));
        var page = _stage.At("apps/dev");
        Assert.Equal("2 package managers on this PC.", page.Lead);
        Assert.Equal("No full answer", page.Row("npm")!.Value);
        Assert.Contains("Updates: The server did not answer.", _stage.At("apps/from/npm").Groups[0].Visible.Select(r => r.Title));

        await page.Row("Ubuntu")!.Button!.Command.ExecuteAsync(null);
        Assert.Contains("WslDistroUpdate", _stage.Did);
    }

    /// <summary>A package manager that only says what it can do.</summary>
    private sealed class Manager(string id) : IPackageManagerAdapter
    {
        public string Id => id;
        public string DisplayName => id;
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.Uninstall;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string version, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) => throw new NotSupportedException();
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => throw new NotSupportedException();
    }
}
