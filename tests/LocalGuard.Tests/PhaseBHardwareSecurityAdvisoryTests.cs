using System.Buffers.Binary;
using System.Text;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseBHardwareSecurityAdvisoryTests
{
    [Fact]
    public void PrivilegedProbeApplier_Merges_Smart_Tpm_And_Mitigations()
    {
        var snap = new DeviceScanSnapshot
        {
            HardwareInfo = new HardwareInfo
            {
                Disks =
                [
                    new DiskHealthInfo { Name = "Example NVMe SSD 1TB", IsPhysicalDisk = true, TotalSizeGb = 931.5 },
                    new DiskHealthInfo { Name = "Volume C:", IsLogicalVolume = true, TotalSizeGb = 931.0, FreeSpaceGb = 500.0 }
                ]
            },
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "tpm", Title = "TPM", Status = HealthStatus.Unknown }]
            }
        };

        const string probeOutput =
            "Warning line ignored\r\n" +
            "LOCALGUARD_PRIV_PROBE_JSON:{\"CapturedUtc\":\"2026-12-17T12:00:00Z\",\"Disks\":[{\"FriendlyName\":\"Example NVMe SSD\",\"Wear\":2,\"Temperature\":41,\"PowerOnHours\":1840,\"ReadErrorsUncorrected\":0,\"WriteErrorsUncorrected\":0}],\"Tpm\":{\"SpecVersion\":\"2.0\",\"IsEnabled\":true,\"IsActivated\":true,\"IsOwned\":true},\"ExploitProtection\":{\"DepEnabled\":true,\"AslrBottomUp\":true,\"CfgEnabled\":true,\"SehopEnabled\":false}}";

        var applied = PrivilegedProbeApplier.TryApplyJson(snap, probeOutput);
        Assert.True(applied);

        var ssd = snap.HardwareInfo.Disks[0];
        Assert.Equal(2, ssd.WearPercent);
        Assert.Equal(41, ssd.TemperatureCelsius);
        Assert.Equal(1840, ssd.PowerOnHours);
        Assert.Equal(0, ssd.ReadErrorsUncorrected);

        var vol = snap.HardwareInfo.Disks[1];
        Assert.Null(vol.WearPercent);
        Assert.Null(vol.TemperatureCelsius);

        var tpm = Assert.Single(snap.SecurityPosture.Checks, c => c.Id == "tpm");
        Assert.Equal(HealthStatus.Healthy, tpm.Status);
        Assert.Contains("2.0", tpm.TechnicalDetails);

        Assert.True(snap.SecurityPosture.ExploitProtectionEnabled);
        Assert.Contains("CFG=True", snap.SecurityPosture.ExploitProtectionSummary);
    }

    [Fact]
    public void ShortcutResolver_And_AsrCatalog_Work_On_Windows()
    {
        if (!OperatingSystem.IsWindows()) return;

        // Build minimal MS-SHLLINK payload with HasLinkInfo flag (0x02) + ASCII LocalBasePath
        const string targetPath = @"C:\Users\Demo\AppData\Local\Programs\Ollama\ollama app.exe";
        var pathBytes = Encoding.ASCII.GetBytes(targetPath + "\0");
        var linkInfoHeaderSize = 28u;
        var linkInfoSize = linkInfoHeaderSize + (uint)pathBytes.Length;
        var buf = new byte[76 + linkInfoSize];

        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), 0x4Cu); // HeaderSize
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x14, 4), 0x02u); // HasLinkInfo
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(76, 4), linkInfoSize);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(80, 4), linkInfoHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(84, 4), 1u); // VolumeIDAndLocalBasePath
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(92, 4), linkInfoHeaderSize); // LocalBasePathOffset
        pathBytes.CopyTo(buf, 76 + (int)linkInfoHeaderSize);

        var resolved = WindowsShortcutResolver.ParseShortcutDetails(buf)?.TargetPath;
        Assert.Equal(targetPath, resolved);

        Assert.Contains("LSASS", WindowsSecurityPostureProvider.MapAsrRuleName("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"));
        Assert.Equal("Block", WindowsSecurityPostureProvider.MapAsrActionMode(1));
        Assert.Equal("Audit", WindowsSecurityPostureProvider.MapAsrActionMode(2));
        Assert.Equal("Warn", WindowsSecurityPostureProvider.MapAsrActionMode(6));
    }
}
