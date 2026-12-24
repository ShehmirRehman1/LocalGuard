using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml.Linq;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Phase3C1PlatformProvidersSecurityTests : IDisposable
{
    private readonly string _tempDir;

    public Phase3C1PlatformProvidersSecurityTests()
    {
        var baseTemp = Path.GetTempPath();
        // macOS /var is an OS-immutable symlink to /private/var; canonicalize so tests exercise inner links rather than rejecting /var itself.
        if (OperatingSystem.IsMacOS() && baseTemp.StartsWith("/var/", StringComparison.Ordinal))
        {
            baseTemp = "/private" + baseTemp;
        }
        _tempDir = Path.Combine(baseTemp, $"LocalGuardPhase3C1_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                DeleteTempSafe(_tempDir);
            }
        }
        catch
        {
            // Ignore Windows handle contention during cleanup
        }
    }

    [Fact]
    public void HostsFileParser_FiltersLoopbackDefaultsAndCatchesInlineCommentEvasion()
    {
        var lines = new[]
        {
            "# comment line",
            "127.0.0.1 localhost",
            "::1 localhost ip6-localhost ip6-loopback",
            "127.0.1.1 localhost.localdomain # standard",
            "1.2.3.4 bank.com # localhost",
            "127.0.0.1 localhost internal-spoof.local",
            "10.0.0.5 dev.api"
        };

        var custom = HostsFileParser.ExtractCustomEntries(lines);
        Assert.Equal(3, custom.Count);
        Assert.Contains("1.2.3.4 bank.com # localhost", custom);
        Assert.Contains("127.0.0.1 localhost internal-spoof.local", custom);
        Assert.Contains("10.0.0.5 dev.api", custom);
    }

    [Fact]
    public void LocalNotificationService_BuildToastXmlBase64_RedactsEscapesAndNeutralizesQuotes()
    {
        var title = "Alert ' <script> ’ Bearer mysecret_token_12345";
        var body = "Run $(calc.exe) & \"check\" tomorrow";

        var b64 = LocalNotificationService.BuildToastXmlBase64(title, body);
        Assert.Matches("^[A-Za-z0-9+/=]+$", b64);

        var xmlText = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        Assert.DoesNotContain("mysecret_token_12345", xmlText, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", xmlText, StringComparison.Ordinal);

        var doc = XDocument.Parse(xmlText);
        var textNodes = doc.Descendants("text").Select(x => x.Value).ToList();
        Assert.Equal(2, textNodes.Count);
        Assert.Contains("’", textNodes[0], StringComparison.Ordinal);
        Assert.Contains("$(calc.exe)", textNodes[1], StringComparison.Ordinal);
    }

    [Fact]
    public void SafeCacheCleaner_DeleteFilesSafe_RespectsMaxAgeAndBlocksReparsePointTraversal()
    {
        var cacheRoot = Path.Combine(_tempDir, "cache");
        var subDir = Path.Combine(cacheRoot, "sub");
        var outsideDir = Path.Combine(_tempDir, "outside-secret-data");
        Directory.CreateDirectory(subDir);
        Directory.CreateDirectory(outsideDir);

        var oldFile = Path.Combine(cacheRoot, "old.tmp");
        var freshFile = Path.Combine(subDir, "fresh.tmp");
        var outsideFile = Path.Combine(outsideDir, "keep-me.txt");
        File.WriteAllText(oldFile, "old");
        File.WriteAllText(freshFile, "fresh");
        File.WriteAllText(outsideFile, "important");

        File.SetCreationTimeUtc(oldFile, DateTime.UtcNow.AddDays(-10));
        File.SetLastWriteTimeUtc(oldFile, DateTime.UtcNow.AddDays(-10));
        File.SetLastWriteTimeUtc(freshFile, DateTime.UtcNow);

        var junctionPath = Path.Combine(cacheRoot, "escape-link");
        var linkCreated = TryCreateDirectoryLink(junctionPath, outsideDir);

        var (deleted, _) = SafeCacheCleaner.DeleteFiles(
            cacheRoot,
            TimeSpan.FromDays(5),
            NullLocalGuardLogger.Instance,
            CancellationToken.None);

        Assert.Equal(1, deleted);
        Assert.False(File.Exists(oldFile));
        Assert.True(File.Exists(freshFile));
        Assert.True(File.Exists(outsideFile));

        if (linkCreated)
        {
            Assert.Equal(0, SafeCacheCleaner.DeleteFiles(junctionPath, null, NullLocalGuardLogger.Instance, CancellationToken.None).Deleted);
            Assert.True(File.Exists(outsideFile));
        }
    }

    [Fact]
    public void PathRepairService_BuildCleanedPath_PreservesEnvVarsUncAndUnmountedDrives()
    {
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Tools",
            @"C:\Users\Alice\bin"
        };

        var sep = OperatingSystem.IsWindows() ? ';' : ':';
        var primaryToolDir = OperatingSystem.IsWindows() ? @"C:\Tools" : "/tools";
        var entries = OperatingSystem.IsWindows()
            ? new[]
            {
                @"C:\Tools",
                @"c:\tools",
                @"%LOCALGUARD_TEST_USER%\bin",
                @"C:\DoesNotExistOnMountedDrive",
                @"Z:\OfflineDrive\bin",
                @"\\fileserver\shared\bin"
            }
            : new[]
            {
                "/tools",
                "/TOOLS",
                "/missing/dir"
            };

        if (!OperatingSystem.IsWindows())
        {
            existing.Add("/tools");
        }

        Environment.SetEnvironmentVariable("LOCALGUARD_TEST_USER", @"C:\Users\Alice");
        try
        {
            var (cleaned, dupes, missing, _) = PathRepairService.BuildCleanedPath(
                string.Join(sep, entries),
                p => existing.Contains(p),
                ignoreCase: true);

            Assert.Equal(1, dupes);
            Assert.Equal(1, missing);
            Assert.Contains(primaryToolDir, cleaned, StringComparison.Ordinal);

            if (OperatingSystem.IsWindows())
            {
                Assert.Contains(@"%LOCALGUARD_TEST_USER%\bin", cleaned, StringComparison.Ordinal);
                Assert.Contains(@"Z:\OfflineDrive\bin", cleaned, StringComparison.Ordinal);
                Assert.Contains(@"\\fileserver\shared\bin", cleaned, StringComparison.Ordinal);
                Assert.DoesNotContain(@"C:\DoesNotExistOnMountedDrive", cleaned, StringComparison.Ordinal);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCALGUARD_TEST_USER", null);
        }
    }

    [Fact]
    public void WindowsShortcutResolver_RejectsCorruptBuffersAndParsesTargetAndLolBinArgs()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.Null(WindowsShortcutResolver.ParseShortcutDetails([]));
        Assert.Null(WindowsShortcutResolver.ParseShortcutDetails(new byte[75]));

        // Truncated IDList length claiming 500 bytes when buffer is only 80 bytes
        var malformed = new byte[80];
        BinaryPrimitives.WriteUInt32LittleEndian(malformed, 0x4Cu);
        BinaryPrimitives.WriteUInt32LittleEndian(malformed.AsSpan(0x14), 1u);
        BinaryPrimitives.WriteUInt16LittleEndian(malformed.AsSpan(76), 500);
        Assert.Null(WindowsShortcutResolver.ParseShortcutDetails(malformed));

        // Build valid MS-SHLLINK with LinkInfo ASCII target and Unicode HasArguments
        const string target = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        const string args = "-NoP -W Hidden -enc SQBFAFgA";

        var targetBytes = Encoding.ASCII.GetBytes(target + "\0");
        var linkInfoHeaderSize = 28u;
        var linkInfoSize = linkInfoHeaderSize + (uint)targetBytes.Length;
        var linkInfo = new byte[linkInfoSize];
        BinaryPrimitives.WriteUInt32LittleEndian(linkInfo.AsSpan(0), linkInfoSize);
        BinaryPrimitives.WriteUInt32LittleEndian(linkInfo.AsSpan(4), linkInfoHeaderSize);
        BinaryPrimitives.WriteUInt32LittleEndian(linkInfo.AsSpan(8), 1u); // VolumeIDAndLocalBasePath
        BinaryPrimitives.WriteUInt32LittleEndian(linkInfo.AsSpan(16), linkInfoHeaderSize);
        targetBytes.CopyTo(linkInfo, (int)linkInfoHeaderSize);

        var argBytes = Encoding.Unicode.GetBytes(args);
        var stringData = new byte[2 + argBytes.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(stringData, (ushort)args.Length);
        argBytes.CopyTo(stringData, 2);

        var lnk = new byte[76 + linkInfo.Length + stringData.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(lnk.AsSpan(0), 0x4Cu);
        // HasLinkInfo (1<<1) | HasArguments (1<<5) | IsUnicode (1<<7)
        BinaryPrimitives.WriteUInt32LittleEndian(lnk.AsSpan(0x14), (1u << 1) | (1u << 5) | (1u << 7));
        linkInfo.CopyTo(lnk, 76);
        stringData.CopyTo(lnk, 76 + linkInfo.Length);

        var parsed = WindowsShortcutResolver.ParseShortcutDetails(lnk);
        Assert.NotNull(parsed);
        Assert.Equal(target, parsed!.TargetPath);
        Assert.Equal(args, parsed.Arguments);
    }

    [Fact]
    public void PackageRegistryHttpClient_CompareVersions_HandlesZerosPreReleaseAndBuildMetadata()
    {
        Assert.Equal(0, PackageRegistryHttpClient.CompareVersions("1.0.0", "1.0"));
        Assert.False(PackageRegistryHttpClient.IsNewerVersion("1.0.0", "1.0"));
        Assert.False(PackageRegistryHttpClient.IsNewerVersion("1.2.3+build1", "1.2.3+build2"));
        Assert.True(PackageRegistryHttpClient.IsNewerVersion("9.0.0", "10.0.0"));
        Assert.True(PackageRegistryHttpClient.IsNewerVersion("2.0.0-rc1", "2.0.0"));
        Assert.False(PackageRegistryHttpClient.IsNewerVersion("2.0.0", "2.0.0-rc1"));
    }

    [Fact]
    public void WindowsOsAndHardwareProvider_ApplyNvidiaSmiOutput_MapsDualGpusOneToOne()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var gpus = new List<GpuInfo>
        {
            new() { Name = "NVIDIA GeForce RTX 4090" },
            new() { Name = "NVIDIA GeForce RTX 4090" }
        };

        const string csv = """
            NVIDIA GeForce RTX 4090, 52, 18, 1200
            NVIDIA GeForce RTX 4090, 69, 94, 18400
            """;

        WindowsOsAndHardwareProvider.ApplyNvidiaSmiOutput(gpus, csv);

        Assert.Equal(52, gpus[0].TemperatureCelsius);
        Assert.Equal(18, gpus[0].UtilizationPercent);
        Assert.Equal(69, gpus[1].TemperatureCelsius);
        Assert.Equal(94, gpus[1].UtilizationPercent);
    }

    [Fact]
    public async Task ChronologicalPipelineEngine_BlocksZeroFreeGbRecordsFailedElevatedStepsAndSkipsBogusInstalledRollbacks()
    {
        var dbZero = new LocalGuardDb(Path.Combine(_tempDir, "zero.db"));
        var advisoriesZero = new LocalAdvisoryService(_tempDir);
        var registryZero = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
        var zeroDiskEngine = new ChronologicalPipelineEngine(
            new DeviceScanOrchestrator(
                new FakeOsHwProvider(freeGb: 0.0, totalGb: 500.0),
                new FakeSecurityProvider(),
                new FakeSoftwareProvider(),
                new RegistryUpdateProvider(registryZero),
                new FakeDiagProvider(),
                new FakeRecoveryProvider(),
                advisoriesZero,
                dbZero),
            new FakeFailingBroker(),
            registryZero,
            dbZero);

        var blockedRun = await zeroDiskEngine.RunAsync(new PipelineOptions { MinFreeSystemDriveGb = 5.0 }, cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(blockedRun.SafetyGuardPassed);
        Assert.Contains(blockedRun.SafetyWarnings, w => w.Contains("0.0 GB", StringComparison.OrdinalIgnoreCase));

        // Now verify failed elevated batch + Installed placeholder rollback suppression + user-space adapter rollback suppression
        var dbExec = new LocalGuardDb(Path.Combine(_tempDir, "exec.db"));
        var fakeAdapter = new FakeUserRollbackAdapter();
        var registryExec = new PackageAdapterRegistry([fakeAdapter], NullLocalGuardLogger.Instance);
        var updates = new List<PendingUpdateItem>
        {
            new()
            {
                Name = "KB5001",
                Id = "KB5001",
                Source = "WindowsUpdate",
                CurrentVersion = "Installed",
                AvailableVersion = "Cumulative Update",
                SuggestedBrokerAction = BrokerActionId.WindowsUpdateInstall
            },
            new()
            {
                Name = "FakeTool",
                Id = "fake.tool",
                Source = "FakeMgr",
                CurrentVersion = "Installed",
                AvailableVersion = "2.0.0"
            }
        };

        var execEngine = new ChronologicalPipelineEngine(
            new DeviceScanOrchestrator(
                new FakeOsHwProvider(freeGb: 100.0, totalGb: 500.0),
                new FakeSecurityProvider(),
                new FakeSoftwareProvider(),
                new FakeUpdateProvider(updates),
                new FakeDiagProvider(),
                new FakeRecoveryProvider(),
                advisoriesZero,
                dbExec),
            new FakeFailingBroker(),
            registryExec,
            dbExec);

        var execRun = await execEngine.RunAsync(new PipelineOptions { CreateRestorePointBeforeChanges = false }, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(execRun.SafetyGuardPassed);

        var elevatedVerif = execRun.VerificationItems.Single(v => v.Id == "KB5001");
        Assert.Equal("Failed", elevatedVerif.ExecutionOutcome);
        Assert.False(elevatedVerif.CanRollback);

        var userVerif = execRun.VerificationItems.Single(v => v.Id == "fake.tool");
        Assert.Equal("Succeeded", userVerif.ExecutionOutcome);
        Assert.False(userVerif.CanRollback);
        Assert.Empty(dbExec.GetRecentRollbackRecords(20));
    }

    [Fact]
    public void WindowsAuthenticodeVerifier_RejectsUnsignedAndTamperedSignedFilesViaWinVerifyTrust()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var unsignedExe = Path.Combine(_tempDir, "unsigned-dummy.exe");
        File.WriteAllBytes(unsignedExe, Encoding.ASCII.GetBytes("MZ" + new string('\0', 128)));
        var (unsignedOk, unsignedPub) = WindowsAuthenticodeVerifier.VerifyFile(unsignedExe, NullLocalGuardLogger.Instance);
        Assert.False(unsignedOk);
        Assert.Equal("Unsigned", unsignedPub);

        var notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        if (!File.Exists(notepadPath)) return;

        var (realOk, realPub) = WindowsAuthenticodeVerifier.VerifyFile(notepadPath, NullLocalGuardLogger.Instance);
        Assert.True(realOk);
        Assert.False(string.IsNullOrWhiteSpace(realPub));

        var tamperedCopy = Path.Combine(_tempDir, "notepad-tampered.exe");
        var bytes = File.ReadAllBytes(notepadPath);
        bytes[^100] ^= 0xFF;
        File.WriteAllBytes(tamperedCopy, bytes);

        var (tamperOk, _) = WindowsAuthenticodeVerifier.VerifyFile(tamperedCopy, NullLocalGuardLogger.Instance);
        Assert.False(tamperOk);
    }

    private static bool TryCreateDirectoryLink(string linkPath, string targetDir)
    {
        try
        {
            Directory.CreateSymbolicLink(linkPath, targetDir);
            return true;
        }
        catch
        {
            if (!OperatingSystem.IsWindows()) return false;
            try
            {
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    ArgumentList = { "/c", "mklink", "/J", linkPath, targetDir },
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                proc?.WaitForExit(3000);
                return Directory.Exists(linkPath);
            }
            catch
            {
                return false;
            }
        }
    }

    private static void DeleteTempSafe(string root)
    {
        foreach (var dir in Directory.EnumerateDirectories(root, "*", SearchOption.TopDirectoryOnly))
        {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            {
                Directory.Delete(dir, recursive: false);
            }
            else
            {
                DeleteTempSafe(dir);
            }
        }
        Directory.Delete(root, recursive: true);
    }

    private sealed class FakeOsHwProvider(double freeGb, double totalGb) : IOsAndHardwareProvider
    {
        public Task<(OsInfo Os, HardwareInfo Hardware)> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult((
                new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Build = "26100" },
                new HardwareInfo
                {
                    Disks =
                    [
                        new DiskHealthInfo
                        {
                            Name = OperatingSystem.IsWindows() ? "Volume C:" : "/",
                            IsLogicalVolume = true,
                            TotalSizeGb = totalGb,
                            FreeSpaceGb = freeGb
                        }
                    ]
                }));
    }

    private sealed class FakeSecurityProvider : ISecurityPostureProvider
    {
        public Task<SecurityPosture> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "fw", Title = "FW", Status = HealthStatus.Healthy }]
            });
    }

    private sealed class FakeSoftwareProvider : ISoftwareInventoryProvider
    {
        public Task<SoftwareInventory> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new SoftwareInventory());
    }

    private sealed class FakeDiagProvider : IDiagnosticsProvider
    {
        public Task<DiagnosticsReport> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new DiagnosticsReport());
    }

    private sealed class FakeRecoveryProvider : IRecoveryProvider
    {
        public Task<RecoveryInfo> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new RecoveryInfo { SystemRestoreEnabled = false });
    }

    private sealed class FakeUpdateProvider(List<PendingUpdateItem> updates) : IUpdateProvider
    {
        public Task<UpdateSummary> CheckUpdatesAsync(
            bool includeOnlineChecks,
            IReadOnlyList<RunningLockProcess> runningLocks,
            CancellationToken cancellationToken) =>
            Task.FromResult(new UpdateSummary { PendingUpdates = updates, OnlineChecksPerformed = includeOnlineChecks });
    }

    private sealed class FakeFailingBroker : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerResult { Succeeded = false, ExitCode = 1, Summary = "Denied" });

        public Task<BrokerBatchResult> ExecuteBatchAsync(
            BrokerBatchRequest request,
            Action<BrokerStreamEvent>? onStreamEvent,
            CancellationToken cancellationToken) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = false, FailedCount = 1 });
    }

    private sealed class FakeUserRollbackAdapter : IPackageManagerAdapter
    {
        public string Id => "FakeMgr";
        public string DisplayName => "Fake Manager";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.Rollback;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { IsAvailable = true });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> runningLocks, CancellationToken ct) => Task.FromResult(new AdapterUpdateCheckResult());
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "OK" });
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Rolled back" });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Uninstalled" });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }
}
