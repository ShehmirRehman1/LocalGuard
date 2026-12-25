using LocalGuard.App.Pages;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Guide;
using LocalGuard.Core.Models;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>What a person sees and can do under Storage. Only made-up files are deleted.</summary>
public sealed class StoragePagesTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    private static CacheFootprintItem Place(string id, string name, double? mb, bool isChosen = true, bool isSafe = true) =>
        new() { CategoryId = id, Category = name, Path = $@"C:\Example\{id}", SizeMb = mb, IsSafeCache = isSafe, IsSelectedForCleanup = isChosen, Note = $"About {name}.", Exists = true };

    internal static DeviceScanSnapshot Scan(string dir) => new()
    {
        HardwareInfo = new HardwareInfo
        {
            Disks =
            [
                new DiskHealthInfo { Name = "Volume D:", IsLogicalVolume = true, TotalSizeGb = 1000, FreeSpaceGb = 40, Status = HealthStatus.AttentionRequired },
                new DiskHealthInfo { Name = "Volume C:", IsLogicalVolume = true, TotalSizeGb = 500, FreeSpaceGb = 120, Status = HealthStatus.Healthy }
            ]
        },
        Diagnostics = new DiagnosticsReport
        {
            CacheFootprints = [Place("web", "Web browser", 3072), Place("npm", "npm", 1024), Place("shaders", "Game graphics", 512, isChosen: false), Place("empty", "Old reports", 0), Place("models", "AI models", 9000, isChosen: false, isSafe: false), Place("dark", "Locked", null)],
            RecycleBin = new RecycleBinContents(2048, 3), PreviousWindowsUtc = DateTimeOffset.UtcNow.AddDays(-4)
        }
    };

    internal static List<Page> EveryPage() => Task.Run(async () =>
    {
        using var stage = new PageStage();
        List<Page> pages = [stage.At("storage"), .. PageCrawler.Crawl(stage.StoragePages, "storage").Values];
        var inside = Directory.CreateDirectory(Path.Combine(stage.Dir, "Movies"));
        await File.WriteAllBytesAsync(Path.Combine(inside.FullName, "film.mp4"), new byte[4096]);
        stage.Show(Scan(stage.Dir));
        await stage.Finder.LookInsideAsync(new SpaceItem(stage.Dir, 0, default));
        pages.AddRange(PageCrawler.Crawl(stage.StoragePages, "storage").Values);
        return pages;
    }).GetAwaiter().GetResult();

    [Fact]
    public void EveryPageThatStorageLinksTo_IsThere()
    {
        _stage.Show(Scan(_stage.Dir));
        var pages = PageCrawler.Crawl(_stage.StoragePages, "storage");

        Assert.All(AppGuide.Screens.Single(s => s.Name == ScreenNames.Storage).Tabs, tab => Assert.Contains($"storage/{tab.Key}", pages.Keys));
        Assert.Contains("storage/place/models", pages.Keys);
        Assert.Contains("storage/old", pages.Keys);
    }

    [Fact]
    public void TheFirstPage_ShowsTheDriveOfWindows_AndWhatCanGo()
    {
        if (OperatingSystem.IsMacOS()) return; // no drive has a letter there
        _stage.Show(Scan(_stage.Dir));
        var page = _stage.At("storage");

        Assert.Equal(("120 GB free", "Of 500 GB on drive C."), (page.Title, page.Lead));
        Assert.Equal(["In use: 376 GB", "Can go: 4.5 GB", "Free: 120 GB"], ((BarRow)page.Groups[0].Visible.First()).Parts.Select(p => p.Spoken));
        Assert.NotNull(page.Button("Clean 4 GB"));
        Assert.Equal(["Web browser", "npm", "Game graphics", "Locked"], page.Groups[2].Visible.Select(r => r.Title));
        Assert.Equal("Unknown", page.Row("Locked")!.Value);
        Assert.Equal(Tone.Wait, page.Row("Drive D")!.Tone);
    }

    [Fact]
    public void ATick_ChangesTheAmount_AndIsRememberedForTheNextScan()
    {
        _stage.Show(Scan(_stage.Dir));
        ((TickRow)_stage.At("storage").Row("Web browser")!).IsTicked = false;
        ((TickRow)_stage.At("storage").Row("Game graphics")!).IsTicked = true;
        Assert.NotNull(_stage.At("storage").Button("Clean 1.5 GB"));

        _stage.Show(Scan(_stage.Dir));
        Assert.NotNull(_stage.At("storage").Button("Clean 1.5 GB"));

        // The cleaning after planned updates reads the same choices
        var places = Scan(_stage.Dir).Diagnostics.CacheFootprints;
        _stage.Db.ApplyCleaningChoices(places);
        Assert.Equal(["npm", "shaders", "empty", "dark"], places.Where(p => p.IsSelectedForCleanup).Select(p => p.CategoryId));
    }

    /// <summary>The rows sorted themselves again below the mouse.</summary>
    [Fact]
    public void ATick_LeavesEveryRowInItsPlace()
    {
        _stage.Show(Scan(_stage.Dir));
        List<string> Order() => [.. _stage.At("storage").Groups.SelectMany(g => g.Visible).OfType<TickRow>().Select(r => r.Id)];
        var before = Order();
        foreach (var id in before.ToList())
        {
            var row = _stage.At("storage").Groups.SelectMany(g => g.Visible).OfType<TickRow>().Single(r => r.Id == id);
            row.IsTicked = !row.IsTicked;
            Assert.Equal(before, Order());
        }
    }

    /// <summary>A saved choice must never make a place deletable that LocalGuard only measures.</summary>
    [Fact]
    public void AChoice_CannotMakeAnUnsafePlaceCleanable()
    {
        _stage.Show(Scan(_stage.Dir));
        _stage.Storage.Choose("models", true);

        Assert.DoesNotContain(_stage.Storage.Cleanable, p => p.CategoryId == "models");
        Assert.False(_stage.Storage.Places.Single(p => p.CategoryId == "models").IsSelectedForCleanup);
        Assert.Null(_stage.At("storage/place/models").Row(SettingNames.CleanThisPlace));
    }

    [Fact]
    public async Task Cleaning_AsksFirst_ThenDeletes_AndSaysHowMuch()
    {
        if (OperatingSystem.IsMacOS()) return; // its temporary folder is behind a link, and cleaning never follows one
        var folder = Directory.CreateDirectory(Path.Combine(_stage.Dir, "web")).FullName;
        await File.WriteAllBytesAsync(Path.Combine(folder, "old.tmp"), new byte[2_000_000], TestContext.Current.CancellationToken);
        _stage.Caches.Add(new CachePlace("web", "Web browser", folder));
        _stage.Show(Scan(_stage.Dir));

        await _stage.Storage.CleanAsync();
        Assert.True(File.Exists(Path.Combine(folder, "old.tmp")));
        Assert.Equal("Clean 4 GB of temporary files?", _stage.Asked!.Title);
        Assert.StartsWith("The Recycle Bin, ", _stage.Asked.Stays, StringComparison.Ordinal);
        Assert.Null(_stage.Asked.WindowsAsks);

        _stage.Agrees = true;
        await _stage.Storage.CleanAsync();
        Assert.False(File.Exists(Path.Combine(folder, "old.tmp")));
        Assert.Contains("scan again", _stage.Did);
        Assert.Empty(_stage.Batches);
        Assert.NotEmpty(_stage.At("storage/done").Groups);
    }

    /// <summary>Somebody wanted to empty the Recycle Bin and pressed "Clean", because the bin was far below.</summary>
    [Fact]
    public void WhatIsInTheRecycleBin_StandsAboveTheTemporaryFiles_WithItsOwnButton()
    {
        var scan = Scan(_stage.Dir);
        scan.Diagnostics.RecycleBin = new RecycleBinContents(12, 150);
        _stage.Show(scan);

        var groups = _stage.At("storage").Groups;
        var bin = groups.ToList().FindIndex(g => g.Visible.Any(r => r.Title == TabNames.RecycleBin));
        Assert.True(bin >= 0 && bin < groups.ToList().FindIndex(g => g.Heading.EndsWith(" can go", StringComparison.Ordinal)));
        Assert.Equal(ButtonNames.EmptyRecycleBin, _stage.At("storage").Row(TabNames.RecycleBin)!.Button!.Text);
    }

    /// <summary>The message was one long sentence with everything that a tool had printed.</summary>
    [Fact]
    public async Task AfterCleaning_TheMessageIsShort_AndEachPlaceIsUnderCleanedLately()
    {
        if (OperatingSystem.IsMacOS()) return;
        var folder = Directory.CreateDirectory(Path.Combine(_stage.Dir, "web")).FullName;
        await File.WriteAllBytesAsync(Path.Combine(folder, "old.tmp"), new byte[2 * 1024 * 1024], TestContext.Current.CancellationToken);
        _stage.Caches.Add(new CachePlace("web", "Web browser", folder));
        _stage.Caches.Add(new CachePlace("npm", "npm", Directory.CreateDirectory(Path.Combine(_stage.Dir, "npm")).FullName) { Tool = new("no-such-tool", [], IsOnlyWay: true) });
        _stage.Show(Scan(_stage.Dir));
        _stage.Agrees = true;

        await _stage.Storage.CleanAsync();

        Assert.Contains("2 MB freed. npm could not be cleaned.", _stage.Did);
        var row = Assert.Single(_stage.At("storage/done").Groups[0].Visible);
        Assert.Equal("2 places", row.Title);
        var inside = _stage.At(row.Path!).Groups.SelectMany(g => g.Visible).Select(r => (r.Title, r.Note)).ToList();
        Assert.Equal([("npm", "no-such-tool was not found."), ("Web browser", "1 file deleted.")], inside);
    }

    [Fact]
    public async Task TheFilesOfWindows_AreCleanedWithOnePermission()
    {
        _stage.Agrees = true;
        _stage.Show(new DeviceScanSnapshot());
        Assert.Empty(_stage.At("storage").Buttons);

        ((TickRow)_stage.At("storage").Row(SettingNames.CleanWindowsTemp)!).IsTicked = true;
        ((TickRow)_stage.At("storage").Row(SettingNames.CleanWindowsParts)!).IsTicked = true;
        await _stage.Storage.CleanAsync();

        Assert.Equal([BrokerActionId.CleanupWindowsTempAndDeliveryOpt, BrokerActionId.DismStartComponentCleanup], Assert.Single(_stage.Batches).Steps.Select(s => s.Action));
        Assert.Equal(OperatingSystem.IsWindows(), _stage.Asked!.WindowsAsks is not null);
    }

    [Fact]
    public async Task WithNothingChosen_NothingIsAskedOrClaimed()
    {
        await _stage.Storage.CleanAsync();

        Assert.Null(_stage.Asked);
        Assert.Equal("Tick something to clean first.", Assert.Single(_stage.Did));
    }

    [Fact]
    public async Task ACleaningThatFails_FreesTheAppAgain()
    {
        var ends = 0;
        var storage = new StorageViewModel(new SafeCacheCleaner(_stage.Db, () => throw new InvalidOperationException("synthetic")), _stage.Db, new Shell { Confirm = _ => Task.FromResult(true), TryBegin = () => true, End = () => ends++ });
        storage.UpdateFromSnapshot(Scan(_stage.Dir));

        await storage.CleanAsync();

        Assert.Equal(1, ends);
    }

    [Fact]
    public void TheRecycleBin_IsOnlyCalledEmpty_WhenWindowsSaidSo()
    {
        var scan = Scan(_stage.Dir);
        _stage.Show(scan);
        Assert.Equal("2 GB in the Recycle Bin", _stage.At("storage/bin").Title);
        Assert.Equal(ButtonRole.Danger, _stage.At("storage/bin").Button(ButtonNames.EmptyRecycleBin)!.Role);

        scan.Diagnostics.RecycleBin = null;
        _stage.Show(scan);
        Assert.Equal("Unknown", _stage.At("storage").Row(TabNames.RecycleBin)!.Value);
        Assert.Null(_stage.At("storage/bin").Button(ButtonNames.EmptyRecycleBin));
        Assert.DoesNotContain("empty", _stage.At("storage/bin").Title, StringComparison.Ordinal);
    }

    /// <summary>An unfinished check must not read as "nothing to clean".</summary>
    [Fact]
    public void WhenThePlacesWereNotRead_ThePageSaysSo()
    {
        _stage.Show(new DeviceScanSnapshot { Coverage = PcPagesTests.Unread("environment.caches") });

        Assert.DoesNotContain(_stage.At("storage").Groups.SelectMany(g => g.Visible), r => r.Title == "No temporary files worth cleaning.");
    }

    [Fact]
    public async Task BigFiles_CanBeSearchedAndOpened()
    {
        var movies = Directory.CreateDirectory(Path.Combine(_stage.Dir, "Movies")).FullName;
        await File.WriteAllBytesAsync(Path.Combine(movies, "film.mp4"), new byte[4096], TestContext.Current.CancellationToken);
        await _stage.Finder.LookInsideAsync(new SpaceItem(movies, 0, default));

        var page = _stage.At("storage/big");
        Assert.NotNull(page.Button(ButtonNames.SearchBigFiles));
        Assert.True(page.Row("film.mp4")!.CanOpen);
        Assert.Equal(PageIcon.Film, page.Row("film.mp4")!.Icon);
    }
}
