using LocalGuard.App.Pages;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>A page stays about its own entry when a new scan finds one more or less. Its button would otherwise act on another one.</summary>
public sealed class EntryPageTests : IDisposable
{
    private readonly PageStage _stage = new();

    public void Dispose() => _stage.Dispose();

    [Theory]
    [InlineData("network/doors", "Example Files")]
    [InlineData("security/holes", "Second")]
    [InlineData("security/start", "Second")]
    [InlineData("pc/drivers", "Second")]
    [InlineData("pc/crashes", "Second")]
    [InlineData("updates", "Second")]
    public void WhenAnEntryAboveGoesAway_ThePageStaysTheSame_AndThatOfTheGoneOneSaysSo(string list, string title)
    {
        _stage.Show(With("First", "Second"));
        var rows = _stage.At(list).Groups.SelectMany(g => g.Visible).OfType<Row>().ToList();
        var stays = rows.First(r => r.Title == title).Path!;
        var goes = rows.First(r => r.Title is "First" or "Old Game").Path!;
        Assert.Equal(title, _stage.At(stays).Title);

        _stage.Show(With("Second"));

        Assert.Equal(title, _stage.At(stays).Title);
        Assert.Equal("It is no longer there", _stage.At(goes).Title);
    }

    [Fact]
    public void TwoEntriesWithTheSameName_HaveTheirOwnPages()
    {
        var all = new[] { "Hub", "hub", "Mouse", "Hub" }.Keyed(n => n);
        Assert.Equal(["Hub", "hub#2", "Mouse", "Hub#3"], all.Select(e => e.Key));
    }

    private static DeviceScanSnapshot With(params string[] names)
    {
        var scan = NetworkPagesTests.Scan();
        if (names.Length == 1) scan.Network.Doors.RemoveAt(0);
        scan.SecurityPosture = new SecurityPosture
        {
            AdvisoryMatches = [.. names.Select(n => new VulnerabilityAdvisoryMatch { ProductName = n, InstalledVersion = "1.0", CveIds = ["CVE-2026-0001"] })],
            StartupEntries = [.. names.Select(n => new StartupEntry { Name = n, Command = n, Location = "Startup folder" })]
        };
        scan.HardwareInfo = new HardwareInfo
        {
            Drivers = [.. names.Select(n => new DriverInfo { DeviceName = n, Version = "1.0" })],
            RecentCrashes = [.. names.Select(n => new ReliabilityEvent { ProductName = n, TimestampUtc = DateTimeOffset.UtcNow })]
        };
        scan.Updates.CrashingSinceUpdate = [.. names.Select(n => new UpdateTrouble { Name = n, Source = "WinGet", Crashes = 2 })];
        return scan;
    }
}
