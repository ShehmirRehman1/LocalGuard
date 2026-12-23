using LocalGuard.App.ViewModels;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class SpaceFinderTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("lg-space-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private void Write(string path, int bytes)
    {
        var full = Path.Combine(_root, path.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllBytes(full, new byte[bytes]);
    }

    [Fact]
    public void TheBiggestFilesAndFoldersComeFirstAndTheSumsAreRight()
    {
        Write("a/deep/er/big.bin", 5000);
        Write("a/small.bin", 10);
        Write("b/middle.bin", 3000);
        Write("top.bin", 100);

        var report = SpaceFinder.Find(_root, 2, null, CancellationToken.None);

        Assert.Equal(["big.bin", "middle.bin"], report.Files.Select(f => f.Name));
        Assert.Equal([("a", 5010L), ("b", 3000L)], report.Folders.Select(f => (f.Name, f.Bytes)));
        Assert.Equal((8110L, 4L, 0, true), (report.Bytes, report.FileCount, report.NotReadable, report.IsComplete));
    }

    [Fact]
    public void ALinkedFolderIsNotCountedTwice()
    {
        if (!OperatingSystem.IsWindows()) return;
        Write("real/file.bin", 1000);
        using var link = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", Path.Combine(_root, "link"), Path.Combine(_root, "real")]) { CreateNoWindow = true, RedirectStandardOutput = true })!;
        link.WaitForExit();
        Assert.True(Directory.Exists(Path.Combine(_root, "link")));

        Assert.Equal(1000, SpaceFinder.Find(_root, 10, null, CancellationToken.None).Bytes);
        Directory.Delete(Path.Combine(_root, "link"));
    }

    [Fact]
    public void AFolderThatCannotBeOpened_IsAnErrorAndNotAnEmptyResult() =>
        Assert.ThrowsAny<IOException>(() => SpaceFinder.Find(Path.Combine(_root, "not-there"), 10, null, CancellationToken.None));

    [Fact]
    public void AStoppedSearchSaysThatItIsOnlyAPart()
    {
        Write("a/file.bin", 1000);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var report = SpaceFinder.Find(_root, 10, null, cts.Token);

        Assert.False(report.IsComplete);
        Assert.StartsWith("Stopped early", SpaceFinderViewModel.Describe("X", report), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AMissingPlaceIsExplainedAndTheNextSearchWorks()
    {
        Write("a/file.bin", 1000);
        var vm = new SpaceFinderViewModel(_ => { });

        await vm.SearchInAsync(Path.Combine(_root, "gone"));
        Assert.Contains("could not be opened", vm.SummaryText, StringComparison.Ordinal);
        Assert.False(vm.IsSearching);

        await vm.LookInsideCommand.ExecuteAsync(new SpaceItem(_root, 0, default));
        Assert.Equal("file.bin", Assert.Single(vm.Files).Name);
        Assert.Equal(_root, vm.SelectedPlace!.Path);
    }
}
