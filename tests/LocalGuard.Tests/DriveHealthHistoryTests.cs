using System.Buffers.Binary;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Trends;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Drive wear, temperature and errors are remembered over time, so that a change is noticed and not only a bad value.</summary>
public sealed class DriveHealthHistoryTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-drive-{Guid.NewGuid():N}");
    private readonly LocalGuardDb _db;

    public DriveHealthHistoryTests()
    {
        Directory.CreateDirectory(_dir);
        _db = new LocalGuardDb(Path.Combine(_dir, "t.db"));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, recursive: true); } catch { /* Cleanup */ }
    }

    [Fact]
    public void NvmeHealthPage_IsDecoded()
    {
        var disk = new DiskHealthInfo();
        Assert.True(NvmeHealthReader.TryApply(Reply(warning: 0, kelvin: 317, spare: 100, used: 8, hours: 2815, mediaErrors: 2), disk, Start));
        Assert.Equal(44, disk.TemperatureCelsius);
        Assert.Equal(8, disk.WearPercent);
        Assert.Equal(100, disk.SparePercent);
        Assert.Equal(2815, disk.PowerOnHours);
        Assert.Equal(2, disk.ReadErrorsUncorrected);
        Assert.False(disk.HasDriveWarning);
        Assert.Equal(Start, disk.HealthReadUtc);
    }

    [Fact]
    public void NvmeHealthPage_ThatIsCutOffOrEmpty_IsRejected()
    {
        var reply = Reply(0, 317, 100, 8, 2815, 0);
        Assert.False(NvmeHealthReader.TryApply(reply.AsSpan(0, 200), new DiskHealthInfo(), Start));
        Assert.False(NvmeHealthReader.TryApply(new byte[reply.Length], new DiskHealthInfo(), Start));
    }

    [Fact]
    public void DriveWarningFlag_MarksTheDriveAsCritical()
    {
        var disk = new DiskHealthInfo { Status = HealthStatus.Healthy, HealthStatusText = "Healthy" };
        NvmeHealthReader.TryApply(Reply(warning: 1, 317, 3, 101, 40000, 0), disk, Start);
        Assert.True(disk.HasDriveWarning);
        Assert.Equal(HealthStatus.Critical, disk.Status);
    }

    [Fact]
    public void SerialNumber_IsNeverKept()
    {
        var key = DriveHealthHistory.BuildDriveKey("Example SSD", "SERIAL-123456");
        Assert.DoesNotContain("123456", key, StringComparison.Ordinal);
        Assert.Equal(key, DriveHealthHistory.BuildDriveKey("Example SSD", " SERIAL-123456 "));
        Assert.NotEqual(key, DriveHealthHistory.BuildDriveKey("Example SSD", "SERIAL-123457"));
    }

    [Fact]
    public void History_KeepsOneReadingPerDay_AndTheNewestOfThatDay()
    {
        _db.SaveDriveReadings([Reading(0, wear: 5)]);
        _db.SaveDriveReadings([Reading(0, wear: 6, hour: 5)]);
        _db.SaveDriveReadings([Reading(0, wear: 4, hour: 1)]); // an older reading of the same day arrives late
        _db.SaveDriveReadings([Reading(1, wear: 7)]);
        Assert.Equal([6, 7], _db.GetDriveReadings().Select(r => r.WearPercent));
    }

    [Fact]
    public void OldAdminCheck_DoesNotOverwriteAFreshReading()
    {
        var snapshot = new DeviceScanSnapshot();
        snapshot.HardwareInfo.Disks.Add(new DiskHealthInfo { Name = "Fresh SSD", IsPhysicalDisk = true, WearPercent = 9, TemperatureCelsius = 40, HealthReadUtc = Start });
        snapshot.HardwareInfo.Disks.Add(new DiskHealthInfo { Name = "Old SATA", IsPhysicalDisk = true });

        PrivilegedProbeApplier.TryApplyJson(snapshot, """
            {"CapturedUtc":"2025-06-01T00:00:00Z","Disks":[{"FriendlyName":"Fresh SSD","Wear":2,"Temperature":70},{"FriendlyName":"Old SATA","Wear":11}]}
            """);

        Assert.Equal(9, snapshot.HardwareInfo.Disks[0].WearPercent);
        Assert.Equal(40, snapshot.HardwareInfo.Disks[0].TemperatureCelsius);
        Assert.Equal(11, snapshot.HardwareInfo.Disks[1].WearPercent);
        Assert.Equal(new DateTimeOffset(2025, 6, 1, 0, 0, 0, TimeSpan.Zero), snapshot.HardwareInfo.Disks[1].HealthReadUtc);
    }

    [Fact]
    public void FirstReading_ClaimsNothingAboutChange()
    {
        var trend = DriveHealthHistory.Assess([Reading(0, wear: 8)]);
        Assert.Equal(HealthStatus.Healthy, trend.Status);
        Assert.Contains("Tracking started", trend.Headline, StringComparison.Ordinal);
    }

    [Fact]
    public void NewErrors_AreCritical_ButOldUnchangedOnesAreNotCalledNew()
    {
        var growing = DriveHealthHistory.Assess([Reading(0, errors: 1), Reading(5, errors: 4)]);
        Assert.Equal(HealthStatus.Critical, growing.Status);
        Assert.Contains("3 new", growing.Headline, StringComparison.Ordinal);

        Assert.NotEqual(HealthStatus.Critical, DriveHealthHistory.Assess([Reading(0, errors: 1), Reading(5, errors: 1)]).Status);
    }

    [Fact]
    public void FastWear_GivesAnEstimate_OnlyWithEnoughHistory()
    {
        var fast = DriveHealthHistory.Assess([Reading(0, wear: 40), Reading(100, wear: 60)]);
        Assert.Equal(HealthStatus.AttentionRequired, fast.Status);
        Assert.Contains("about 7 months", fast.Headline, StringComparison.Ordinal);

        var slow = DriveHealthHistory.Assess([Reading(0, wear: 6), Reading(365, wear: 8)]);
        Assert.Equal(HealthStatus.Healthy, slow.Status);

        var tooSoon = DriveHealthHistory.Assess([Reading(0, wear: 40), Reading(7, wear: 41)]);
        Assert.Equal(HealthStatus.Healthy, tooSoon.Status);
        Assert.DoesNotContain("month", tooSoon.Headline, StringComparison.Ordinal);
    }

    [Fact]
    public void MuchHotterThanUsual_IsNoticed()
    {
        var days = Enumerable.Range(0, 8).Select(d => Reading(d, temp: 42)).Append(Reading(8, temp: 63)).ToList();
        var trend = DriveHealthHistory.Assess(days);
        Assert.Equal(HealthStatus.AttentionRequired, trend.Status);
        Assert.Contains("42", trend.Headline, StringComparison.Ordinal);
    }

    [Fact]
    public void AWorryingChange_BecomesAFinding()
    {
        var snapshot = new DeviceScanSnapshot();
        snapshot.HardwareInfo.DriveTrends.Add(DriveHealthHistory.Assess([Reading(0, wear: 40), Reading(100, wear: 60)]));
        var (_, findings) = DiagnosticRuleEngine.Evaluate(snapshot);
        Assert.Contains(findings, f => f.RuleId.StartsWith("hardware.disk.trend.", StringComparison.Ordinal) && f.Severity == FindingSeverity.Medium);
    }

    private static DriveHealthReading Reading(int day, int? wear = 5, int? temp = 40, long? errors = 0, int hour = 3) => new()
    {
        DriveKey = "k1", Name = "Example SSD", TakenUtc = Start.Date.AddDays(day).AddHours(hour), WearPercent = wear, TemperatureCelsius = temp, UncorrectedErrors = errors
    };

    /// <summary>A reply shaped like Windows' answer to IOCTL_STORAGE_QUERY_PROPERTY for the NVMe health page.</summary>
    private static byte[] Reply(byte warning, ushort kelvin, byte spare, byte used, ulong hours, ulong mediaErrors)
    {
        var reply = new byte[8 + 40 + 512];
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(24), 40);
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(28), 512);
        var page = reply.AsSpan(48);
        page[0] = warning;
        BinaryPrimitives.WriteUInt16LittleEndian(page[1..], kelvin);
        page[3] = spare;
        page[5] = used;
        BinaryPrimitives.WriteUInt64LittleEndian(page[128..], hours);
        BinaryPrimitives.WriteUInt64LittleEndian(page[160..], mediaErrors);
        return reply;
    }
}
