using LocalGuard.Core.Identity;
using LocalGuard.Core.Models;
using LocalGuard.Core.Rules;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class LiveShakedownRegressionTests
{
    [Fact]
    public void WindowsAuthenticodeVerifier_VerifiesSignedWindowsBinaryAndFlagsUnsignedFile()
    {
        if (!OperatingSystem.IsWindows()) return;

        var cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var (isSigned, publisher) = WindowsAuthenticodeVerifier.VerifyFile(cmdExe);

        Assert.True(isSigned);
        Assert.False(string.IsNullOrWhiteSpace(publisher));
        Assert.DoesNotContain("Unsigned", publisher!, StringComparison.OrdinalIgnoreCase);

        var tempBin = Path.Combine(Path.GetTempPath(), $"lg-unsigned-{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllBytes(tempBin, [0x4D, 0x5A, 0x00, 0x00]);
            var (unsignedFlag, unsignedPub) = WindowsAuthenticodeVerifier.VerifyFile(tempBin);
            Assert.False(unsignedFlag);
            Assert.Equal("Unsigned", unsignedPub);
        }
        finally
        {
            try { if (File.Exists(tempBin)) File.Delete(tempBin); } catch { }
        }
    }

    [Fact]
    public void DiagnosticRuleEngine_DoesNotFlagPhysicalDiskAsLowFreeSpace()
    {
        var snapshot = new DeviceScanSnapshot
        {
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy }]
            },
            HardwareInfo = new HardwareInfo
            {
                Disks =
                [
                    new DiskHealthInfo
                    {
                        Name = "Example NVMe SSD 1TB",
                        MediaType = "SSD",
                        BusType = "NVMe",
                        IsPhysicalDisk = true,
                        IsLogicalVolume = false,
                        Status = HealthStatus.Healthy,
                        TotalSizeGb = 931.5,
                        FreeSpaceGb = 0
                    },
                    new DiskHealthInfo
                    {
                        Name = "Volume D:",
                        MediaType = "NTFS",
                        IsLogicalVolume = true,
                        Status = HealthStatus.AttentionRequired,
                        TotalSizeGb = 100.0,
                        FreeSpaceGb = 5.0
                    }
                ]
            }
        };

        var (_, findings) = DiagnosticRuleEngine.Evaluate(snapshot);

        Assert.DoesNotContain(findings, f => f.RuleId.Contains("samsung-ssd-990-pro-1tb"));
        Assert.Contains(findings, f => f.RuleId == "hardware.disk.low-space.volume-d-");
    }

    [Fact]
    public void SoftwareIdentityResolver_DoesNotFlagWslBackendDistroAsDockerOverlap()
    {
        var apps = new List<InstalledApplication>
        {
            new() { Name = "Docker Desktop", PackageId = "Docker.DockerDesktop", Version = "4.50.0", Source = "WinGet" },
            new() { Name = "docker-desktop", PackageId = "docker-desktop", Version = "WSL2", Source = "WSL" }
        };

        var overlaps = SoftwareIdentityResolver.DetectOverlaps(apps);

        Assert.DoesNotContain(overlaps, o => o.CanonicalId == "docker-desktop");
    }

    [Fact]
    public void UniversalDiagnosticsAdapter_DoesNotReportTrailingSlashSelfShadowing()
    {
        var raw = @"C:\Program Files\nodejs\;C:\Program Files\nodejs;C:\Program Files\PowerShell\7\";
        var existingDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Program Files\nodejs",
            @"C:\Program Files\PowerShell\7"
        };
        var existingFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Program Files\nodejs\node.exe",
            @"C:\Program Files\PowerShell\7\pwsh.exe"
        };

        var report = UniversalDiagnosticsAdapter.AnalyzePathValues(
            raw,
            existingDirs.Contains,
            existingFiles.Contains,
            isWindows: true);

        Assert.Empty(report.CommandShadows);
        Assert.Single(report.DuplicatePathEntries);
    }

    [Fact]
    public void AiWorkspaceAdapter_ParsesCodexTomlEnvSubtableWithoutCreatingFakeServer()
    {
        const string toml = """
            [mcp_servers.node_repl]
            command = "C:\\Tools\\node_repl.exe"

            [mcp_servers.node_repl.env]
            API_KEY = "secret"
            PORT = "3000"

            [mcp_servers.n8n]
            url = "http://localhost:5678/mcp"
            """;

        var servers = AiWorkspaceAdapter.ParseCodexTomlMcp(toml, "~/.codex/config.toml");

        Assert.Equal(2, servers.Count);
        var nodeRepl = Assert.Single(servers, s => s.Name == "node_repl");
        Assert.Equal(@"C:\Tools\node_repl.exe", nodeRepl.Command);
        Assert.Equal(2, nodeRepl.EnvVarCount);
        Assert.DoesNotContain(servers, s => s.Name == "node_repl.env");
    }

    [Fact]
    public void WindowsOsAndHardwareProvider_PendingRenameFilterIgnoresTempDeletes()
    {
        if (!OperatingSystem.IsWindows()) return;

        string[] tempOnly =
        [
            @"\??\C:\Users\alice\AppData\Local\Temp\scoped_dir123\tmp.dll",
            string.Empty,
            @"\??\C:\Windows\Temp\installer_scratch.tmp",
            @"\??\C:\Users\alice\AppData\Local\Temp\old.tmp"
        ];
        Assert.Equal(0, WindowsOsAndHardwareProvider.CountSubstantivePendingRenames(tempOnly));

        string[] systemFileUpgrade =
        [
            @"\??\C:\Program Files\App\new_core.dll",
            @"\??\C:\Program Files\App\core.dll"
        ];
        Assert.Equal(1, WindowsOsAndHardwareProvider.CountSubstantivePendingRenames(systemFileUpgrade));
    }
}
