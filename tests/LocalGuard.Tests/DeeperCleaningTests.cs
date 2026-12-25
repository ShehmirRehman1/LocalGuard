using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class DeeperCleaningTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("lg-clean-").FullName;
    private readonly UserFolders _folders;

    public DeeperCleaningTests() => _folders = new UserFolders(Path.Combine(_root, "profile"), Path.Combine(_root, "local"), Path.Combine(_root, "roaming"), Path.Combine(_root, "temp"));

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Put(string folder, string file, int size = 1000)
    {
        var path = Path.Combine(_root, folder, file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, new byte[size]);
        return path;
    }

    private CachePlace Find(string id) => CachePlaces.Find(_folders).Single(p => p.Id == id);

    private async Task<(bool IsComplete, string Summary)> CleanAsync(string id, bool isRunning = false)
    {
        var db = new LocalGuardDb(Path.Combine(_root, "db", "test.db"));
        var result = await new SafeCacheCleaner(db, () => CachePlaces.Find(_folders), NullLocalGuardLogger.Instance, _ => isRunning).CleanSelectedCachesAsync([id]);
        return (result.IsComplete, result.Details);
    }

    [Fact]
    public async Task BrowserCleaning_DeletesOnlyCaches_InEveryProfile()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string chrome = "local/Google/Chrome/User Data";
        string[] caches =
        [
            Put($"{chrome}/Default/Cache/Cache_Data", "f_000001"), Put($"{chrome}/Profile 1/Code Cache/js", "a_0"), Put($"{chrome}/Guest Profile/GPUCache", "data_1"), Put($"{chrome}/ShaderCache", "data_1")
        ];
        string[] personal =
        [
            Put($"{chrome}/Default/Network", "Cookies"), Put($"{chrome}/Default", "Login Data"), Put($"{chrome}/Default", "History"), Put($"{chrome}/Default", "Bookmarks"),
            Put($"{chrome}/Default/Local Storage/leveldb", "000003.log"), Put($"{chrome}/Default/Service Worker/CacheStorage/x", "index"), Put(chrome, "Local State"), Put($"{chrome}/Other Folder/Cache", "keep")
        ];

        var (isComplete, _) = await CleanAsync("browser-cache-chrome");

        Assert.True(isComplete);
        Assert.All(caches, f => Assert.False(File.Exists(f)));
        Assert.All(personal, f => Assert.True(File.Exists(f)));
    }

    [Fact]
    public async Task BrowserCleaning_AlsoDeletesPackageCopiesAndOldReports()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string edge = "local/Microsoft/Edge/User Data";
        string[] gone = [Put($"{edge}/component_crx_cache", "a.crx"), Put($"{edge}/extensions_crx_cache", "b.crx"), Put($"{edge}/Crashpad/reports", "c.dmp"), Put($"{edge}/BrowserMetrics", "d.pma")];
        string[] kept = [Put($"{edge}/Crashpad", "settings.dat"), Put($"{edge}/Default/Extensions/abc/1.0", "manifest.json")];

        Assert.True((await CleanAsync("browser-cache-edge")).IsComplete);

        Assert.All(gone, f => Assert.False(File.Exists(f), f));
        Assert.All(kept, f => Assert.True(File.Exists(f), f));
    }

    [Fact]
    public async Task EditorCleaning_DeletesOldInstallersOfExtensions_ButNoSettingsAndNoUnsavedFiles()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string code = "roaming/Code";
        string[] gone = [Put($"{code}/Cache/Cache_Data", "f_1"), Put($"{code}/Code Cache/js", "a_0"), Put($"{code}/CachedData/abc", "x.code"), Put($"{code}/CachedExtensionVSIXs", "maker.extension-1.0")];
        string[] kept = [Put(code, "Local State"), Put($"{code}/User", "settings.json"), Put($"{code}/Backups/1/file", "unsaved"), Put($"{code}/User/History/1", "old.txt")];

        Assert.True((await CleanAsync("app-cache-code")).IsComplete);

        Assert.All(gone, f => Assert.False(File.Exists(f), f));
        Assert.All(kept, f => Assert.True(File.Exists(f), f));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // a running build would lose files that it has just listed as present
    public async Task GradleCleaning_IsNeverTickedByItself_AndWaitsForJavaPrograms(bool isRunning)
    {
        if (!OperatingSystem.IsWindows()) return;
        var cache = Put("profile/.gradle/caches/modules-2/files-2.1/org.example", "a.jar");
        string[] kept = [Put("profile/.gradle", "gradle.properties"), Put("profile/.gradle/wrapper/dists/gradle-9", "gradle.bat")];

        Assert.Equal(!isRunning, (await CleanAsync("gradle-cache", isRunning)).IsComplete);

        Assert.Equal(isRunning, File.Exists(cache));
        Assert.All(kept, f => Assert.True(File.Exists(f), f));
        Assert.False(Find("gradle-cache").IsChosen);
        Assert.Contains("java", Find("gradle-cache").Programs);
    }

    [Fact]
    public async Task FirefoxCleaning_KeepsTheProfile()
    {
        if (!OperatingSystem.IsWindows()) return;
        var cache = Put("local/Mozilla/Firefox/Profiles/abc.default/cache2/entries", "0A1B");
        var profile = Put("local/Mozilla/Firefox/Profiles/abc.default", "logins.json");

        await CleanAsync("browser-cache-firefox");

        Assert.False(File.Exists(cache));
        Assert.True(File.Exists(profile));
    }

    [Fact]
    public async Task OpenBrowser_KeepsItsCache_AndTheSummarySaysSo()
    {
        if (!OperatingSystem.IsWindows()) return;
        var cache = Put("local/Google/Chrome/User Data/Default/Cache/Cache_Data", "data_1");

        var (isComplete, summary) = await CleanAsync("browser-cache-chrome", isRunning: true);

        Assert.True(File.Exists(cache));
        Assert.False(isComplete);
        Assert.Contains("The app is open", summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OpenApp_IsNoticedByItsLockedCache()
    {
        if (!OperatingSystem.IsWindows()) return;
        var index = Put("roaming/Example Chat/Cache/Cache_Data", "index");
        var other = Put("roaming/Example Chat/Code Cache/js", "a_0");
        Put("roaming/Example Chat", "Local State");
        using (new FileStream(index, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
        {
            Assert.False((await CleanAsync("app-cache-example chat")).IsComplete);
            Assert.True(File.Exists(other));
        }

        Assert.True((await CleanAsync("app-cache-example chat")).IsComplete);
        Assert.False(File.Exists(other));
        Assert.True(File.Exists(Path.Combine(_root, "roaming/Example Chat/Local State")));
    }

    [Fact]
    public async Task DownloadsOfScoopBunAndDeno_AreDeleted_AndTheirToolsAreNot()
    {
        if (!OperatingSystem.IsWindows()) return;
        string[] kept = [Path.Combine(_folders.Profile, "scoop", "apps", "jq", "jq.exe"), Path.Combine(_folders.Profile, ".bun", "install", "global", "tool.js"), Path.Combine(_folders.Local, "deno", "location_data", "saved")];
        string[] gone = [Path.Combine(_folders.Profile, "scoop", "cache", "jq#1.exe"), Path.Combine(_folders.Profile, ".bun", "install", "cache", "a.npm"), Path.Combine(_folders.Local, "deno", "npm", "a.js")];
        foreach (var file in kept.Concat(gone))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            await File.WriteAllTextAsync(file, "x", TestContext.Current.CancellationToken);
        }

        foreach (var id in new[] { "scoop-cache", "bun-cache", "deno-cache" }) Assert.True((await CleanAsync(id)).IsComplete);

        Assert.All(kept, file => Assert.True(File.Exists(file), file));
        Assert.All(gone, file => Assert.False(File.Exists(file), file));
        Assert.True(Find("scoop-cache").IsChosen);
        Assert.False(Find("deno-cache").IsChosen);
        Assert.True(Find("go-module-cache").Tool!.IsOnlyWay); // Go makes these files read-only
    }

    [Fact]
    public async Task TheMessage_SaysWhatCameFree()
    {
        if (!OperatingSystem.IsWindows()) return;
        Put(Path.Combine("local", "pnpm-cache"), "a.json", 2 * 1024 * 1024);
        Directory.CreateDirectory(Path.Combine(_folders.Profile, "scoop", "cache"));
        Put(Path.Combine("local", "Google", "Chrome", "User Data", "Default", "Cache"), "b");
        var db = new LocalGuardDb(Path.Combine(_root, "db", "test.db"));

        var result = await new SafeCacheCleaner(db, () => CachePlaces.Find(_folders), NullLocalGuardLogger.Instance, _ => true).CleanSelectedCachesAsync(["pnpm-cache", "scoop-cache", "browser-cache-chrome"], TestContext.Current.CancellationToken);

        Assert.Equal((2.0, "2 MB freed."), (result.FreedMb, result.Message.Split(" 1 open")[0]));
    }

    /// <summary>An app that is open is no failure. The question before the cleaning said that it keeps its files.</summary>
    [Theory]
    [InlineData(0, 0, "2.6 GB freed.")]
    [InlineData(1, 0, "2.6 GB freed. 1 open app kept its files.")]
    [InlineData(3, 0, "2.6 GB freed. 3 open apps kept their files.")]
    [InlineData(1, 1, "2.6 GB freed. Store 0 could not be cleaned. 1 open app kept its files.")]
    [InlineData(0, 2, "2.6 GB freed. 2 places could not be cleaned.")]
    public void TheMessage_IsShort(int open, int failed, string message)
    {
        var result = new CleaningResult(2698.8, [new("Web", "", CleaningEnd.Done), .. Enumerable.Range(0, open).Select(i => new CleanedPlace($"App {i}", "", CleaningEnd.AppIsOpen)), .. Enumerable.Range(0, failed).Select(i => new CleanedPlace($"Store {i}", "", CleaningEnd.Failed))]);
        Assert.Equal((message, failed > 0, open + failed == 0), (result.Message, result.HasFailed, result.IsComplete));
    }

    [Theory]
    [InlineData(0, "Cleaned by npm.")]
    [InlineData(1, "npm could not clean it, exit code 1: npm error EPERM.")]
    public void WhatAToolPrints_IsShownOnlyWhenItFailed(int exitCode, string note) =>
        Assert.Equal(note, SafeCacheCleaner.NoteOf("npm.cmd", new ProcessRunResult(true, exitCode, "", exitCode == 0 ? "npm warn using --force" : "╰─▶ npm error EPERM", false)));

    [Fact]
    public void FolderThatIsNoChromiumApp_IsNotListed()
    {
        Put("roaming/Example Editor/Cache", "important.bin");
        Assert.DoesNotContain(CachePlaces.Find(_folders), p => p.Id.StartsWith("app-cache-", StringComparison.Ordinal));
    }

    [Fact]
    public void CachesPeopleMayMiss_AreNeverTickedForThem()
    {
        if (!OperatingSystem.IsWindows()) return;
        Put("local/Google/Chrome/User Data/Default/Cache", "x");
        Put("roaming/Example Chat/Cache", "x");
        Put("roaming/Example Chat/Code Cache", "x");
        Put("roaming/Example Chat", "Local State");

        var asked = CachePlaces.Find(_folders).Where(p => p.Id.StartsWith("browser-cache-", StringComparison.Ordinal) || p.Id.StartsWith("app-cache-", StringComparison.Ordinal) || p.Id == "shader-cache").ToList();

        Assert.Equal(3, asked.Count);
        Assert.All(asked, p => Assert.False(p.IsChosen));
        Assert.All(asked, p => Assert.NotEmpty(p.Note));
    }

    [Fact]
    public void Measuring_CountsOnlyWhatCleaningWouldDelete()
    {
        if (!OperatingSystem.IsWindows()) return;
        Put("local/Google/Chrome/User Data/Default/Cache", "x", 2 * 1024 * 1024);
        Put("local/Google/Chrome/User Data/Default", "History", 5 * 1024 * 1024);
        MakeOld(Put("temp", "old.tmp", 1024 * 1024), 8);
        File.SetLastWriteTimeUtc(Put("temp", "unpacked-today.dll", 1024 * 1024), DateTime.UtcNow.AddDays(-900));
        Put("temp", "new.tmp", 1024 * 1024);

        Assert.Equal(2, CachePlaces.MeasureMb(Find("browser-cache-chrome"), NullLocalGuardLogger.Instance, CancellationToken.None));
        Assert.Equal(1, CachePlaces.MeasureMb(Find("user-temp-old"), NullLocalGuardLogger.Instance, CancellationToken.None));
    }

    [Fact]
    public void HelperCleaning_LeavesNewFoldersLinksAndOpenFiles()
    {
        if (!OperatingSystem.IsWindows()) return;
        var open = Put("win/in-use", "open.tmp");
        var readOnly = Put("win", "readonly.tmp");
        var outside = Put("outside", "keep.txt");
        foreach (var file in new[] { open, readOnly, outside }) MakeOld(file, 20);
        File.SetAttributes(readOnly, FileAttributes.ReadOnly);
        var newEmpty = Directory.CreateDirectory(Path.Combine(_root, "win", "new-empty")).FullName;
        using (var link = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", Path.Combine(_root, "win", "link"), Path.Combine(_root, "outside")]) { CreateNoWindow = true, RedirectStandardOutput = true })!) link.WaitForExit();

        using (new FileStream(open, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.Equal((1, 1), OldFileCleanup.Delete(Path.Combine(_root, "win"), TimeSpan.FromDays(7), CancellationToken.None));
        }

        Assert.True(File.Exists(open));
        Assert.False(File.Exists(readOnly));
        Assert.True(File.Exists(outside));
        Assert.True(Directory.Exists(newEmpty)); // a program may be about to use it
        Assert.Equal((0, 1), OldFileCleanup.Delete(Path.Combine(_root, "win", "link"), TimeSpan.FromDays(7), CancellationToken.None));
        Directory.Delete(Path.Combine(_root, "win", "link"));
    }

    /// <summary>The helper cleans as administrator, so this list may only grow on purpose.</summary>
    [Fact]
    public void HelperCleaning_KnowsOnlyTheseFolders()
    {
        var places = WindowsCleanup.OldFilePlaces("W", "S").ToDictionary(p => p.Folder.Replace(Path.DirectorySeparatorChar, '/'), p => p.Days, StringComparer.Ordinal);
        Assert.Equal(new Dictionary<string, int>(StringComparer.Ordinal)
        {
            ["W/Temp"] = 7,
            ["S/Microsoft/Windows/WER/ReportArchive"] = 14,
            ["S/Microsoft/Windows/WER/ReportQueue"] = 14,
            ["W/Minidump"] = 30,
            ["W/LiveKernelReports"] = 30,
            ["W/SoftwareDistribution/Download"] = 30 // a waiting update is younger than that
        }, places);
    }

    /// <summary>Between finding a file and deleting it, somebody could put a link in its way. The open file tells where it really is.</summary>
    [WindowsFact]
    public void HelperCleaning_ChecksTheOpenFileOnceMoreBeforeDeleting()
    {
        var cutoff = DateTime.UtcNow.AddDays(-7);
        var old = Put("real", "old.txt");
        var fresh = Put("real", "new.txt");
        MakeOld(old, 20);
        var link = Path.Combine(_root, "way");
        using (var made = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, Path.Combine(_root, "real")]) { CreateNoWindow = true, RedirectStandardOutput = true })!) made.WaitForExit();

        Assert.False(OldFileCleanup.TryDelete(Path.Combine(link, "old.txt"), cutoff)); // reached through a link
        Assert.False(OldFileCleanup.TryDelete(link, DateTime.MaxValue)); // a link itself
        Assert.False(OldFileCleanup.TryDelete(fresh, cutoff)); // no longer old
        Assert.True(File.Exists(old));
        Assert.True(File.Exists(fresh));
        Assert.True(Directory.Exists(link));
        Directory.Delete(link);

        var real = Path.Combine(FileHandles.RealPath(Path.Combine(_root, "real")), "old.txt");
        using (new FileStream(real, FileMode.Open, FileAccess.Read, FileShare.Read)) Assert.Equal((0, 1), OldFileCleanup.DeleteFile(real, TimeSpan.FromDays(7)));
        Assert.Equal((1, 0), OldFileCleanup.DeleteFile(real, TimeSpan.FromDays(7)));
        Assert.Equal((0, 0), OldFileCleanup.DeleteFile(real, TimeSpan.FromDays(7))); // nothing there any more
    }

    /// <summary>An unpacked file keeps the date it had in the archive. Seen on a two hour old Windows, where 304 MB counted as older than a week.</summary>
    [Fact]
    public void AFileUnpackedToday_IsNotOld_HoweverOldItsContentIs()
    {
        var folder = Path.Combine(_root, "fresh");
        var file = Put("fresh", "part-of-a-running-setup.dll");
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddDays(-900));
        if (File.GetCreationTimeUtc(file) < DateTime.UtcNow.AddDays(-1)) return; // this file system does not know when a file was made

        Assert.Equal(0, SafeCacheCleaner.DeleteFiles(folder, TimeSpan.FromDays(7), NullLocalGuardLogger.Instance, CancellationToken.None).Deleted);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal((0, 0), OldFileCleanup.Delete(folder, TimeSpan.FromDays(7), CancellationToken.None));
            Assert.Equal((0, 0), OldFileCleanup.DeleteFile(file, TimeSpan.FromDays(7)));
        }

        Assert.True(File.Exists(file));
    }

    private static void MakeOld(string file, int days)
    {
        File.SetCreationTimeUtc(file, DateTime.UtcNow.AddDays(-days));
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddDays(-days));
    }

    [Fact]
    public void RemovingThePreviousWindows_TakesNoTarget_AndIsCalledFinal()
    {
        Assert.True(BrokerRequestRules.ValidateStep(new BrokerBatchStep { Action = BrokerActionId.RemovePreviousWindows }).IsValid);
        var spec = Question.For(BrokerActionId.RemovePreviousWindows, null, "test");
        Assert.True(spec.IsDestructive);
        Assert.Contains("Cannot be undone", spec.Undo, StringComparison.Ordinal);
    }
}
