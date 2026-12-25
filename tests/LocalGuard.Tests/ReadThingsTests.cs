using System.Collections;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>A check that says how many things it read can also show them.</summary>
public sealed class ReadThingsTests
{
    /// <summary>Lists that many checks share or that only compare. What is in them has pages of its own.</summary>
    private static readonly string[] Shared = ["SecurityPosture.Checks", "SecurityPosture.ExtraProtections", "SecurityPosture.ClosedHoles", "SecurityPosture.AdvisoryMatches", "HardwareInfo.DriveTrends"];

    public static TheoryData<string> ListChecks() => [.. ScanCheckCatalog.All.Where(c => c.Facts.Any(f => !Shared.Contains(f) && ListOf(new DeviceScanSnapshot(), f) is not null)).Select(c => c.Id)];

    [Theory]
    [MemberData(nameof(ListChecks))]
    public void EveryListThatACheckReads_CanBeSeen(string id)
    {
        var scan = new DeviceScanSnapshot();
        foreach (var fact in ScanCheckCatalog.Find(id)!.Facts)
        {
            if (ListOf(scan, fact) is not { } list) continue;
            var item = list.GetType().GetGenericArguments()[0];
            list.Add(item == typeof(string) ? "x" : Activator.CreateInstance(item)!);
        }

        // What makes a list belong to its check
        foreach (var app in scan.SoftwareInventory.Applications) app.Source = id switch { "software.windows-list" => "WindowsRegistry", "software.python" => "Python", _ => "Applications" };
        foreach (var place in scan.Diagnostics.CacheFootprints) place.Exists = true;
        foreach (var disk in scan.HardwareInfo.Disks) disk.IsLogicalVolume = false;
        Assert.NotEmpty(ReadThings.Of(new CheckRecord { Id = id }, scan));
    }

    [Fact]
    public void AppsAndUpdates_AreSeenAtTheirSource()
    {
        var scan = new DeviceScanSnapshot();
        scan.SoftwareInventory.Applications = [new() { Name = "Papyrus", Version = "1.0", Source = "WinGet" }, new() { Name = "left-pad", Version = "2.0", Source = "npm" }];
        scan.Updates.PendingUpdates = [new() { Name = "Papyrus", CurrentVersion = "1.0", AvailableVersion = "2.0", Source = "WinGet" }];
        Assert.Equal([new("left-pad", "2.0")], ReadThings.Of(new CheckRecord { Id = ScanCheckCatalog.SoftwarePrefix + "npm" }, scan));
        Assert.Equal([new("Papyrus", "1.0 → 2.0")], ReadThings.Of(new CheckRecord { Id = ScanCheckCatalog.UpdatePrefix + "WinGet" }, scan));
        Assert.Empty(ReadThings.Of(new CheckRecord { Id = "os.uptime" }, scan));
    }

    private static IList? ListOf(DeviceScanSnapshot scan, string fact)
    {
        object? value = scan;
        foreach (var part in fact.Split('.'))
        {
            if (value?.GetType().GetProperty(part) is not { } property) return null;
            value = property.GetValue(value);
        }

        return value as IList;
    }
}
