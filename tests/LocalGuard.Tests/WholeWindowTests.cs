using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LocalGuard.App.Views;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Opens the real window with a made-up PC.</summary>
[Collection(nameof(OpensTheApp))]
public sealed class WholeWindowTests
{
    [Fact]
    public Task TheWindow_ShowsMenuHomeProblemAndSearch() => Opened((window, env, settle) =>
    {
        env.Main.Home.Show(HomePagesTests.Troubled(), null);
        settle();
        Picture(window, "w-home");
        Assert.Contains(Seen<TextBlock>(window), t => t.Text == "Turn on Windows Firewall");

        env.Main.Pages.Open("home/security.uac");
        settle();
        Picture(window, "w-problem");
        Assert.Contains(Seen<Button>(window), b => AutomationProperties.GetName(b) == "Back to Home");

        window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        settle();
        Assert.Equal("home", env.Main.Pages.Path);

        env.Main.Pages.Open("home/more");
        settle();
        Picture(window, "w-more");

        window.KeyPress(Key.K, RawInputModifiers.Control, PhysicalKey.K, "k");
        settle();
        window.KeyTextInput("rest");
        settle();
        Picture(window, "w-search");
        Assert.Contains(env.Main.SearchResults, r => r.Title.Contains("Restore", StringComparison.Ordinal));
        window.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
        settle();
        Assert.False(env.Main.IsSearchOpen);
        Picture(window, "w-old");
    });

    [Theory]
    [InlineData("updates")]
    [InlineData("updates/app/WinGet:quiet")]
    [InlineData("settings/auto")]
    [InlineData("settings/each")]
    [InlineData("settings/rules")]
    [InlineData("activity/updates")]
    public Task TheUpdatesPages_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        var scan = UpdatesPagesTests.Busy(env.Db);
        env.Main.Updates.UpdateFromSnapshot(scan);
        env.Main.Schedule.UpdateFromSnapshot(scan);
        var root = path.Split('/')[0];
        env.Main.Navigate(root, null);
        if (path != root) env.Main.Pages.Open(path);
        settle();
        Picture(window, "u-" + path.Replace('/', '-').Replace(':', '-'));
        Assert.Contains(Seen<TextBlock>(window), t => t.Text == env.Main.Pages.Current!.Title);
        Assert.True(path == root || string.Equals(env.Main.Pages.BackText, root, StringComparison.OrdinalIgnoreCase));
    });

    [Theory]
    [InlineData("storage")]
    [InlineData("storage/what")]
    [InlineData("storage/place/web")]
    [InlineData("storage/big")]
    [InlineData("storage/bin")]
    [InlineData("pc")]
    [InlineData("pc/drives")]
    [InlineData("pc/drive/Example SSD")]
    [InlineData("pc/crashes")]
    [InlineData("pc/windows")]
    [InlineData("pc/tool/SfcScanNow")]
    [InlineData("pc/path")]
    [InlineData("pc/about")]
    [InlineData("pc/restore")]
    [InlineData("pc/drivers")]
    [InlineData("pc/lists")]
    public Task TheStorageAndPcPages_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        var scan = PcPagesTests.Scan(Path.GetTempPath());
        env.Main.Storage.UpdateFromSnapshot(scan);
        env.Main.Pc.UpdateFromSnapshot(scan);
        env.Main.AppLists.UpdateFromSnapshot(scan);
        if (path == "pc/lists") env.Main.AppLists.Save();
        env.Main.Navigate(path.Split('/')[0], path.Contains('/', StringComparison.Ordinal) ? path[(path.IndexOf('/', StringComparison.Ordinal) + 1)..] : null);
        settle();
        Picture(window, "s-" + path.Replace('/', '-'));
        IsOpen(env, path);
    });

    [Theory]
    [InlineData("security")]
    [InlineData("security/antivirus")]
    [InlineData("security/windows")]
    [InlineData("security/check/protection.plain-passwords")]
    [InlineData("security/extra")]
    [InlineData("security/extra/folder-protection")]
    [InlineData("security/holes")]
    [InlineData("security/hole/Example Browser|1.0")]
    [InlineData("security/unchecked")]
    [InlineData("security/closed")]
    [InlineData("security/start")]
    [InlineData("security/start/app/Odd helper|Winlogon")]
    [InlineData("security/start/service/examplesvc")]
    [InlineData(@"security/start/task/\Example\Updater")]
    [InlineData("security/addons")]
    [InlineData("security/addon/Edge|Default|abc")]
    [InlineData("security/drivers")]
    public Task TheSecurityPages_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        env.Db.SaveProtectionUndo("folder-protection", 0);
        env.Main.Security.UpdateFromSnapshot(SecurityPagesTests.Scan());
        env.Main.Navigate("security", path == "security" ? null : path["security/".Length..]);
        settle();
        Picture(window, "z-" + path.Replace('/', '-'));
        IsOpen(env, path);
    });

    [Theory]
    [InlineData("network")]
    [InlineData("network/attackers")]
    [InlineData("network/public")]
    [InlineData("network/lookups")]
    [InlineData("network/wifi")]
    [InlineData("network/router")]
    [InlineData("network/devices")]
    [InlineData("network/device/02:00:5E:00:53:03")]
    [InlineData("network/live")]
    [InlineData("network/live/LocalGuard.CutOff.BA02105C0FD5F2F1")]
    [InlineData("network/doors")]
    [InlineData(@"network/door/C:\APPS\CHAT\CHAT.EXE")]
    [InlineData("network/programs")]
    [InlineData("network/saved")]
    public Task TheNetworkPages_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        var look = env.Main.Network.LookAsync(CancellationToken.None);
        while (!look.IsCompleted) settle();
        env.Main.ApplySnapshot(NetworkPagesTests.Scan(), null);
        env.Main.Navigate("network", path == "network" ? null : path["network/".Length..]);
        settle();
        Picture(window, "n-" + path.Replace('/', '-'));
        IsOpen(env, path);
    });

    [Theory]
    [InlineData("apps")]
    [InlineData("apps/all")]
    [InlineData("apps/app/WinGet:Papyrus")]
    [InlineData("apps/copies/git")]
    [InlineData("apps/dev")]
    [InlineData("apps/ai")]
    [InlineData("apps/server/Editor|files")]
    [InlineData("apps/left")]
    public Task TheAppsPages_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        var scan = AppsPagesTests.Scan(Path.GetTempPath());
        env.Main.Updates.UpdateFromSnapshot(scan);
        env.Main.Apps.UpdateFromSnapshot(scan);
        env.Main.Navigate("apps", path == "apps" ? null : path["apps/".Length..]);
        settle();
        Picture(window, "a-" + path.Replace('/', '-').Replace(':', '-'));
        IsOpen(env, path);
        if (path != "apps") return;

        // Typing goes on while the rows below change
        var field = Seen<TextBox>(window).Single();
        field.Focus();
        window.KeyTextInput("p");
        settle();
        window.KeyTextInput("ap");
        settle();
        Assert.Equal("pap", field.Text);
        Assert.Contains(Seen<TextBlock>(window), t => t.Text == "Papyrus");
        Assert.DoesNotContain(Seen<TextBlock>(window), t => t.Text == "Zed 01");
        Picture(window, "a-found");
    });

    [Theory]
    [InlineData("activity")]
    [InlineData("activity/changes")]
    [InlineData("activity/did")]
    [InlineData("activity/scans")]
    [InlineData("activity/checks")]
    [InlineData("activity/check/test.security chip")]
    [InlineData("activity/servers")]
    [InlineData("activity/never")]
    [InlineData("activity/reports")]
    [InlineData("activity/log")]
    [InlineData("settings")]
    [InlineData("settings/about")]
    [InlineData("settings/data")]
    public Task ActivityAndSettings_AreDrawn(string path) => Opened((window, env, settle) =>
    {
        ActivityPagesTests.Fill(env);
        var parts = path.Split('/', 2);
        env.Main.Navigate(parts[0], parts.Length > 1 ? parts[1] : null);
        settle();
        Picture(window, "v-" + path.Replace('/', '-').Replace(' ', '-'));
        IsOpen(env, path);
    });

#if DEBUG
    /// <summary>The pictures of the README. They show the made-up PC only.</summary>
    [Fact]
    public Task TheShowcase_IsDrawn() => Opened((window, env, settle) =>
    {
        window.SetRenderScaling(2); // sharp on every screen
        env.Main.LoadSyntheticDemoSnapshot();
        foreach (var path in new[] { "home", "updates", "security", "security/holes", "security/extra", "network", "network/devices", "apps", "storage", "pc", "activity", "activity/reports", "settings" })
        {
            var parts = path.Split('/', 2);
            env.Main.Navigate(parts[0], parts.Length > 1 ? parts[1] : null);
            settle();
            Picture(window, "r-" + path);
            IsOpen(env, path);
            Assert.DoesNotContain(Seen<TextBlock>(window), t => t.Text == "Not looked yet.");
        }

        SavePictures();
        var (width, height) = (window.Width, window.Height);
        (window.Width, window.Height) = (1080, 760); // close enough to read beside a text
        foreach (var path in new[] { "updates", "security", "network", "storage" })
        {
            env.Main.Navigate(path, null);
            settle();
            Picture(window, "n-" + path);
        }

        (window.Width, window.Height) = (width, height);
        env.Main.Navigate("storage", null);
        settle();
        _ = env.Main.Pages.Current!.Buttons[0].Command.ExecuteAsync(null);
        settle();
        Picture(window, "r-question");
        window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
        settle();
        env.Main.Navigate("home", null);
        settle();
        env.Main.OpenSearchCommand.Execute(null);
        env.Main.SearchText = "quill";
        settle();
        Picture(window, "r-search");
    });

    /// <summary>In every part of the app, one thing opens where it is, also in a big window.</summary>
    [Theory]
    [InlineData("home")]
    [InlineData("updates")]
    [InlineData("security")]
    [InlineData("network")]
    [InlineData("apps")]
    [InlineData("storage")]
    [InlineData("pc")]
    [InlineData("activity")]
    [InlineData("settings")]
    public Task OneThing_OpensWhereItIs(string path) => Opened((window, env, settle) =>
    {
        (window.Width, window.Height) = (1720, 1040);
        env.Main.LoadSyntheticDemoSnapshot();
        env.Main.Navigate(path, null);
        settle();
        var rows = env.Main.Pages.Current!.Groups.SelectMany(g => g.Visible).Where(r => r.OpensHere).ToList();
        foreach (var row in rows.Where((_, i) => i is 0 or 2))
        {
            env.Main.Pages.OpenRowCommand.Execute(row);
            Assert.NotNull(row.Inside);
        }

        settle();
        Picture(window, "f-" + path);
        IsOpen(env, path);
    });

    /// <summary>The pictures beside the features in the README are those of the app.</summary>
    private static void SavePictures()
    {
        if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is not { Length: > 0 } folder) return;
        foreach (var icon in Enum.GetValues<LocalGuard.App.Pages.PageIcon>())
        {
            var picture = (Avalonia.Media.IImage)LocalGuard.App.Converters.PictureConverter.Instance.Convert(icon, typeof(object), null, System.Globalization.CultureInfo.InvariantCulture)!;
            using var drawn = new Avalonia.Media.Imaging.RenderTargetBitmap(new Avalonia.PixelSize(128, 128));
            using (var context = drawn.CreateDrawingContext()) context.DrawImage(picture, new Avalonia.Rect(picture.Size), new Avalonia.Rect(0, 0, 128, 128));
            drawn.Save(Path.Combine(folder, $"i-{icon}.png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
        }
    }

#endif

    [Fact]
    public Task ASwitch_SpringsBack_WhenThePersonSaysNo() => Opened((window, env, settle) =>
    {
        env.Main.Ask = _ => Task.FromResult(false);
        env.Main.ApplySnapshot(SecurityPagesTests.Scan(), null);
        env.Main.Pages.Open("security/extra");
        settle();
        var row = env.Main.Pages.Current!.Groups.SelectMany(g => g.Visible).First(r => r.Switch is { IsOn: false });
        var drawn = window.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ToggleButton>().Single(t => t.IsEffectivelyVisible && t.DataContext == row);
        Assert.InRange(drawn.Bounds.Width, 50, 54);
        drawn.IsChecked = true;
        settle();
        Assert.Equal((false, false), (row.Switch!.IsOn, drawn.IsChecked));
    });

    [Fact]
    public Task ARunningScan_IsSeenStepByStepOnHome_AndInTheMenuOnEveryPage() => Opened((window, env, settle) =>
    {
        env.Main.ApplySnapshot(TodoListTests.Many(), null);
        Assert.True(env.Main.TryAcquireBusy());
        env.Main.ActiveOperationText = "Scanning…";
        var ledger = new LocalGuard.Core.Coverage.ScanLedger(LocalGuard.Core.Coverage.CheckPlatforms.Windows);
        string[] sources = ["WinGet", "Chocolatey", "npm"];
        foreach (var source in sources) ledger.Expect(LocalGuard.Core.Coverage.ScanCheckCatalog.Outdated(source, source));
        var steps = ledger.Progress().Steps;
        env.Main.ShowProgress(new([.. steps.Select((s, i) => s with { IsDone = i < steps.Count / 2 || s.Title.EndsWith("npm", StringComparison.Ordinal), IsRunning = i == steps.Count / 2 || s.Title.EndsWith("WinGet", StringComparison.Ordinal), Outcome = LocalGuard.Core.Coverage.CheckOutcome.Ok, Found = 2 })]));
        settle();
        Picture(window, "scan-home");
        Assert.InRange(env.Main.Percent, 45, 60);

        env.Main.Pages.OpenRoot("storage");
        settle();
        Picture(window, "scan-storage");
        Assert.Contains(Seen<TextBlock>(window), t => t.Text == $"{env.Main.Percent}%");
        env.Main.ReleaseBusy();
        settle();
        Assert.DoesNotContain(Seen<TextBlock>(window), t => t.Text == "Scanning…");
    });

    [Fact]
    public Task TheScore_StaysInTheMiddle_WhenARowUnfolds() => Opened((window, env, settle) =>
    {
        (window.Width, window.Height) = (1720, 900);
        env.Main.ApplySnapshot(TodoListTests.Many(), null);
        settle();
        var before = Top();
        env.Main.Pages.OpenRowCommand.Execute(env.Main.Pages.Current!.Groups[0].Visible.First(r => r.OpensHere));
        settle();
        Assert.InRange(Top(), before - 2, before + 2);

        double Top() => window.GetVisualDescendants().OfType<Avalonia.Controls.ContentControl>().Single(c => c.Classes.Contains("lg-score")) is var score ? Avalonia.VisualExtensions.TranslatePoint(score, default, window)!.Value.Y + (score.Bounds.Height / 2) : 0;
    });

    /// <summary>Whatever a problem or a hint is about is listed right below it. No button only leads to another page of LocalGuard.</summary>
    [Fact]
    public Task AProblem_IsSolvedWhereItIs() => Opened((window, env, settle) =>
    {
        var scan = TodoListTests.Many();
        env.Main.ApplySnapshot(scan, null);
        settle();
        List<LocalGuard.App.Pages.Row> rows = [.. env.Main.Pages.Current!.Groups.SelectMany(g => g.All)];
        Assert.True(rows.Count >= 6);
        env.Main.Pages.Open("home/more");
        rows.AddRange(env.Main.Pages.Current!.Groups.Where(g => g.Heading == "Small hints").SelectMany(g => g.All));
        Assert.All(rows.Where(r => r.Path is not null), row =>
        {
            var inside = env.Main.Home.Build(row.Path!)!;
            Assert.DoesNotContain(inside.Buttons, b => b.Text.StartsWith("Open ", StringComparison.Ordinal) && b.Text != LocalGuard.Core.Guide.ButtonNames.OpenInWindows);
            var things = env.Main.Home.Problems.FirstOrDefault(p => row.Path == LocalGuard.App.Pages.HomePages.PathOf(p))?.Things.Count ?? 0;
            if (things > 1) Assert.Contains(inside.Groups, g => g.Count == things);
        });
    });

    /// <summary>Below a name, a number alone does not say what it counts.</summary>
    [Fact]
    public Task WhatStandsBelowAName_IsNeverOnlyANumber() => Opened((window, env, settle) =>
    {
        foreach (var scan in new[] { SecurityPagesTests.Scan(), NetworkPagesTests.Protected(), TodoListTests.Many() })
        {
            env.Main.ApplySnapshot(scan, null);
            foreach (var path in env.Main.Menu.Select(m => m.Key).Concat(["security/start", "security/windows", "pc/drivers", "pc/about", "apps/all", "settings/data", "network/live", "network/doors", "activity/checks"]))
            {
                env.Main.Pages.OpenRoot(path);
                Assert.All(env.Main.Pages.Current!.Groups.SelectMany(g => g.All).Where(r => r.HasValueBelow), r => Assert.False(r.Value.All(char.IsAsciiDigit), $"{path}: {r.Title} {r.Value}"));
            }
        }
    });

    /// <summary>How many pages below the side menu each page is, going only where a click really opens a page.</summary>
    [Fact]
    public Task Depth_OfASavedScan() => Opened((window, env, settle) =>
    {
        if (Environment.GetEnvironmentVariable("LOCALGUARD_SCAN") is not { Length: > 0 } copy || Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is not { Length: > 0 } folder) return;
        env.Main.ApplySnapshot(new LocalGuard.Core.Storage.LocalGuardDb(copy).GetLatestSnapshot()!, null);
        var depth = new Dictionary<string, (int Depth, string From, string Title)>(StringComparer.Ordinal);
        var open = new Queue<(string Path, int Depth, string From)>(env.Main.Menu.Select(m => (m.Key, 0, string.Empty)));
        while (open.TryDequeue(out var next))
        {
            if (depth.ContainsKey(next.Path)) continue;
            env.Main.Pages.OpenRoot(next.Path);
            var page = env.Main.Pages.Current!;
            depth[next.Path] = (next.Depth, next.From, page.Title);
            var rows = new Queue<LocalGuard.App.Pages.Row>(page.Groups.SelectMany(g => g.All).Append(page.Hint).OfType<LocalGuard.App.Pages.Row>());
            for (var seen = 0; seen < 3000 && rows.TryDequeue(out var row); seen++)
            {
                if (row.Path is null || !row.CanOpen) continue;
                if (!row.OpensHere) { open.Enqueue((row.Path, next.Depth + 1, next.Path)); continue; }
                if (row.Key.Count(c => c == '/') > 40) continue;
                env.Main.Pages.OpenRowCommand.Execute(row);
                foreach (var inner in row.Inside!.Groups.SelectMany(g => g.All)) if (inner.Path != row.Path && inner.Key.Length < 260) rows.Enqueue(inner);
            }
        }

        (window.Width, window.Height) = (1720, 1400);
        foreach (var root in new[] { "home", "home/more" })
        {
            env.Main.Pages.OpenRoot(root);
            settle();
            Picture(window, "q-" + root.Replace('/', '-'));
            var all = env.Main.Pages.Current!.Groups.SelectMany(g => g.All).Where(r => r.OpensHere).Select(r => r.Id).ToList();
            foreach (var id in all)
            {
                env.Main.Pages.OpenRoot(root);
                var row = env.Main.Pages.Current!.Groups.SelectMany(g => g.All).First(r => r.Id == id);
                env.Main.Pages.OpenRowCommand.Execute(row);
                settle();
                Picture(window, $"q-{root.Replace('/', '-')}-{all.IndexOf(id)}");
            }
        }

        File.WriteAllLines(Path.Combine(folder, "depth.txt"), depth.OrderBy(d => d.Value.Depth).Select(d => $"{d.Value.Depth} {d.Key}  <- {d.Value.From}"));
    });

    /// <summary>
    /// Walks through the whole app like a person: opens every page, clicks every row and writes down what each click gave.
    /// Set LOCALGUARD_SCAN to a copy of a database and LOCALGUARD_PICTURES to a folder outside the repository.
    /// </summary>
    [Theory]
    [InlineData("home,updates,settings")]
    [InlineData("security,network,activity")]
    [InlineData("apps,storage,pc")]
    public Task ASavedScan_CanBeWalkedThrough(string areas) => Opened((window, env, settle) =>
    {
        if (Environment.GetEnvironmentVariable("LOCALGUARD_SCAN") is not { Length: > 0 } copy || Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is not { Length: > 0 } folder) return;
        env.Main.ApplySnapshot(new LocalGuard.Core.Storage.LocalGuardDb(copy).GetLatestSnapshot()!, null);
        env.Main.Updates.ReadWhatsNew = (_, _) => Task.FromResult(new LocalGuard.Platform.Universal.WhatsNew(
            "## Added\n" + string.Join('\n', Enumerable.Range(1, 9).Select(i => $"- Example point {i} says what is new in this version (#{i})")) + "\n## Fixed\n" +
            string.Join('\n', Enumerable.Range(1, 9).Select(i => $"- Example fix {i} for a list that did not open by @someone")), "https://example.com/new"));
        var walk = new AppWalk(window, env, settle);
        foreach (var area in areas.Split(',')) walk.Through(area);
        File.WriteAllText(Path.Combine(folder, $"walk-{areas.Split(',')[0]}.txt"), walk.Notes);
    });

    internal static IEnumerable<T> Seen<T>(Window window) where T : Control => window.GetVisualDescendants().OfType<T>().Where(c => c.IsEffectivelyVisible);

    private static void IsOpen(AppTestEnv env, string path)
    {
        Assert.Equal(path, env.Main.Pages.Path);
        Assert.NotEqual("It is no longer there", env.Main.Pages.Current!.Title);
    }

    internal static void Picture(Window window, string name)
    {
        name = string.Concat(name.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '-'));
        if (Environment.GetEnvironmentVariable("LOCALGUARD_PICTURES") is not { Length: > 0 } folder) return;
        for (var end = DateTime.UtcNow.AddSeconds(name.StartsWith("w-", StringComparison.Ordinal) ? 1.1 : 0.4); DateTime.UtcNow < end; Thread.Sleep(20)) Settle();
        using var picture = window.CaptureRenderedFrame();
        picture?.Save(Path.Combine(folder, name + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    internal static void Settle()
    {
        for (var i = 0; i < 20; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }
    }

    internal static async Task Opened(Action<MainWindow, AppTestEnv, Action> test)
    {
        await AppThread.Session.Dispatch(() =>
        {
            using var env = new AppTestEnv();
            var window = new MainWindow { DataContext = env.Main };
            window.Show();
            Settle();
            try
            {
                test(window, env, Settle);
            }
            finally
            {
                window.Close();
            }
        }, TestContext.Current.CancellationToken);
    }
}
