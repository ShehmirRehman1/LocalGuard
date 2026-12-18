using System.Text.Json;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using Xunit;

namespace LocalGuard.Tests;

public sealed class AiBridgeAndReportTests
{
    [Fact]
    public void PrivacyScrubber_MasksPersonalIdentifiersWithoutCorruptingVersions()
    {
        var input = @"Host WORKSTATION-99 path C:\Users\alice\AppData\Local\npm-cache version 26.003.22210.1 and /home/alice/.config with Bearer tok_1234567890abcdef and mac AA:BB:CC:DD:EE:FF";
        var scrubbed = PrivacyScrubber.Scrub(input, "WORKSTATION-99", anonymizePersonalInfo: true);

        Assert.Contains("[DEVICE]", scrubbed, StringComparison.Ordinal);
        Assert.DoesNotContain("WORKSTATION-99", scrubbed, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"C:\Users\[USER]\AppData", scrubbed, StringComparison.Ordinal);
        Assert.Contains("/home/[USER]/.config", scrubbed, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", scrubbed, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("26.003.22210.1", scrubbed, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_MAC]", scrubbed, StringComparison.Ordinal);
        Assert.DoesNotContain("tok_1234567890abcdef", scrubbed, StringComparison.Ordinal);

        Assert.Equal("127.0.0.1", PrivacyScrubber.ScrubNetworkValue("127.0.0.1", anonymizePersonalInfo: true));
        Assert.Equal("[REDACTED_IP]", PrivacyScrubber.ScrubNetworkValue("192.168.1.44", anonymizePersonalInfo: true));
        Assert.Equal("[REDACTED_MAC]", PrivacyScrubber.ScrubNetworkValue("00-11-22-33-44-55", anonymizePersonalInfo: true));
    }

    [Fact]
    public void AiBrief_UsesStringEnumsUnescapedArrowsAndScrubsPrivacy()
    {
        var snap = BuildRichSampleSnapshot();
        var json = ReportExporter.ExportAiBriefJson(snap, [new AuditRecord { Action = "QuickScan", Target = @"C:\Users\bob\doc", Result = "Succeeded" }], anonymizePersonalInfo: true);

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("localguard.ai-brief.v1", root.GetProperty("schemaVersion").GetString());
        Assert.True(root.GetProperty("anonymizedPersonalIdentifiers").GetBoolean());
        Assert.True(root.GetProperty("secretsRedacted").GetBoolean());
        Assert.Equal("[DEVICE]", root.GetProperty("summary").GetProperty("deviceLabel").GetString());
        Assert.Equal("Attention", root.GetProperty("summary").GetProperty("overallStatus").GetString());

        Assert.Contains("Create Restore Point", json, StringComparison.Ordinal);
        Assert.Contains("availableLocalGuardActions", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("→", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u2192", json, StringComparison.Ordinal);
        Assert.DoesNotContain("MY-SECRET-HOST", json, StringComparison.Ordinal);
        Assert.DoesNotContain(@"C:\Users\bob", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("super_secret_token_999", json, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.50.12", json, StringComparison.Ordinal);

        var prompt = ReportExporter.ExportAiBriefPrompt(snap, [], anonymizePersonalInfo: true);
        Assert.Contains("I scanned my Windows PC locally using LocalGuard", prompt, StringComparison.Ordinal);
        Assert.Contains("```json", prompt, StringComparison.Ordinal);
    }

    [Fact]
    public void ExportHtml_IncludesAllSectionsZeroUrlsAndNeutralizesXssPayload()
    {
        var snap = BuildRichSampleSnapshot();
        snap.Findings.Add(new DiagnosticFinding
        {
            RuleId = "xss.probe",
            Category = "Security",
            Severity = FindingSeverity.Critical,
            Title = "Test</script><img src=x onerror=alert(1)>Finding",
            PlainSummary = "Check https://example.com/bad payload",
            Recommendation = "Use Repair button"
        });

        var html = ReportExporter.ExportHtml(
            snap,
            [new AuditRecord { Action = "RunRepair", Target = "System", Result = "Succeeded" }],
            trends: new TrendReport { Summary = "Stable", Indicators = [new TrendIndicator { Metric = "Disk", Direction = "Stable", Status = HealthStatus.Healthy, Detail = "Good" }] });

        Assert.Contains("LocalGuard Device Health", html, StringComparison.Ordinal);
        Assert.Contains("connect-src 'none'", html, StringComparison.Ordinal);
        Assert.Contains("What To Click in LocalGuard", html, StringComparison.Ordinal);
        Assert.Contains("Historical Trends", html, StringComparison.Ordinal);
        Assert.Contains("lg-ai-brief-payload", html, StringComparison.Ordinal);
        Assert.Contains("Example NVMe SSD", html, StringComparison.Ordinal);
        Assert.Contains("PowerShell", html, StringComparison.Ordinal);
        Assert.DoesNotContain("http://", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("https://", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img src=x onerror=alert(1)>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("MY-SECRET-HOST", html, StringComparison.Ordinal);
        Assert.DoesNotContain("super_secret_token_999", html, StringComparison.Ordinal);
    }

    [Fact]
    public void ComputeHealthScore_MatchesOverviewViewModelScore()
    {
        var snap = BuildRichSampleSnapshot();
        var expected = DeviceReportBuilder.ComputeHealthScore(snap);

        var vm = new OverviewViewModel((_, _, _) => Task.CompletedTask, () => Task.CompletedTask);
        vm.UpdateFromSnapshot(snap);

        Assert.Equal(expected, vm.HealthScore);
    }

    [Fact]
    public async Task ExecutePlanAsync_UsesSingleUacBatchForElevatedItemsAndEmitsProgress()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-batch-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var db = new LocalGuardDb(Path.Combine(tempDir, "test.db"));
            db.Initialize();
            var broker = new RecordingBatchBroker();
            var registry = new PackageAdapterRegistry([new StubWinGetAdapter()], NullLocalGuardLogger.Instance);
            var svc = new MaintenanceExecutionService(broker, registry, db);

            var plan = new MaintenancePlan
            {
                Profile = MaintenanceProfile.Balanced,
                Items =
                [
                    new MaintenancePlanItem
                    {
                        Order = 1,
                        Disposition = PlanItemDisposition.WillUpdate,
                        Update = new PendingUpdateItem
                        {
                            Name = "PowerShell",
                            Id = "Microsoft.PowerShell",
                            Source = "winget-stub",
                            CurrentVersion = "7.6.11.0",
                            AvailableVersion = "7.7.1.0",
                            SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage
                        }
                    },
                    new MaintenancePlanItem
                    {
                        Order = 2,
                        Disposition = PlanItemDisposition.WillUpdate,
                        Update = new PendingUpdateItem
                        {
                            Name = "GitHub CLI",
                            Id = "GitHub.cli",
                            Source = "winget-stub",
                            CurrentVersion = "2.106.1",
                            AvailableVersion = "2.108.0",
                            SuggestedBrokerAction = BrokerActionId.WingetUpgradePackage
                        }
                    }
                ]
            };

            var progressEvents = new List<BatchProgressEvent>();
            var report = await svc.ExecutePlanAsync(plan, evt => progressEvents.Add(evt));

            Assert.Equal(1, broker.BatchCalls);
            Assert.Equal(0, broker.SingleCalls);
            Assert.Equal(2, report.SucceededCount);
            Assert.Equal(0, report.FailedCount);
            Assert.Contains(progressEvents, e => e.PackageName == "PowerShell" && e.State == "Succeeded");
            Assert.Contains(progressEvents, e => e.PackageName == "GitHub CLI" && e.State == "Succeeded");
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private sealed class RecordingBatchBroker : IBrokerClient
    {
        public int SingleCalls { get; private set; }
        public int BatchCalls { get; private set; }

        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            SingleCalls++;
            return Task.FromResult(new BrokerResult { Succeeded = true });
        }

        public Task<BrokerBatchResult> ExecuteBatchAsync(
            BrokerBatchRequest request,
            Action<BrokerStreamEvent>? onStreamEvent,
            CancellationToken cancellationToken)
        {
            BatchCalls++;
            var results = new List<BrokerStepResult>();
            foreach (var step in request.Steps)
            {
                onStreamEvent?.Invoke(new BrokerStreamEvent { StepId = step.StepId, EventType = "StepStarted", Message = "Starting..." });
                onStreamEvent?.Invoke(new BrokerStreamEvent { StepId = step.StepId, EventType = "StepCompleted", Succeeded = true, Message = "Upgraded." });
                results.Add(new BrokerStepResult { StepId = step.StepId, Succeeded = true, ExitCode = 0, Summary = "Upgraded" });
            }
            return Task.FromResult(new BrokerBatchResult { Succeeded = true, CompletedCount = results.Count, StepResults = results });
        }
    }

    private sealed class StubWinGetAdapter : IPackageManagerAdapter
    {
        public string Id => "winget-stub";
        public string DisplayName => "WinGet Stub";
        public AdapterCapabilities Capabilities => AdapterCapabilities.Discover | AdapterCapabilities.CheckOutdated | AdapterCapabilities.Upgrade | AdapterCapabilities.SmokeVerify | AdapterCapabilities.RequiresElevation;
        public bool IsSupportedOnCurrentOs() => true;
        public Task<bool> IsAvailableAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<AdapterDiscoveryResult> DiscoverInstalledAsync(CancellationToken ct) => Task.FromResult(new AdapterDiscoveryResult { AdapterId = Id });
        public Task<AdapterUpdateCheckResult> CheckOutdatedAsync(IReadOnlyList<RunningLockProcess> locks, CancellationToken ct) => Task.FromResult(new AdapterUpdateCheckResult { AdapterId = Id });
        public Task<AdapterExecutionResult> UpgradeAsync(PendingUpdateItem item, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = true, Summary = "Single upgrade" });
        public Task<AdapterExecutionResult> UninstallAsync(string packageId, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false });
        public Task<AdapterExecutionResult> RollbackAsync(string packageId, string targetVersion, IBrokerClient broker, Action<string>? onOutputLine, CancellationToken ct) =>
            Task.FromResult(new AdapterExecutionResult { Succeeded = false });
        public Task<bool> VerifySmokeAsync(string packageId, CancellationToken ct) => Task.FromResult(true);
    }

    private static DeviceScanSnapshot BuildRichSampleSnapshot() => new()
    {
        MachineName = "MY-SECRET-HOST",
        UserName = "bob",
        OverallStatus = HealthStatus.AttentionRequired,
        OsInfo = new OsInfo
        {
            Platform = "Windows",
            Edition = "Windows 11 Pro",
            Version = "24H2",
            Build = "26100",
            PendingReboot = true,
            LifecycleStatus = OsLifecycleStatus.Supported
        },
        HardwareInfo = new HardwareInfo
        {
            Manufacturer = "ExampleCorp",
            Model = "Example-Board-1",
            CpuName = "8-Core Example CPU",
            LogicalCores = 16,
            TotalMemoryGb = 32,
            AvailableMemoryGb = 14,
            Disks = [new DiskHealthInfo { Name = "Example NVMe SSD", MediaType = "SSD", BusType = "NVMe", TotalSizeGb = 931.5, HealthStatusText = "Healthy", Status = HealthStatus.Healthy }]
        },
        SecurityPosture = new SecurityPosture
        {
            Checks =
            [
                new SecurityCheckResult { Id = "defender", Title = "Antivirus", Status = HealthStatus.Healthy, PlainSummary = "Active" },
                new SecurityCheckResult { Id = "pua", Title = "PUA Protection", Status = HealthStatus.AttentionRequired, PlainSummary = "Audit only", SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection, RecommendedActionText = "Enable PUA" }
            ],
            NetworkListeners = [new NetworkListenerEntry { Protocol = "TCP", LocalAddress = "192.168.50.12", Port = 8080, ProcessName = "node" }]
        },
        SoftwareInventory = new SoftwareInventory
        {
            Applications = [new InstalledApplication { Name = "PowerShell", PackageId = "Microsoft.PowerShell", Version = "7.6.11.0", Source = "WinGet", Publisher = "Microsoft" }],
            DetectedManagers = ["WinGet"]
        },
        Updates = new UpdateSummary
        {
            OnlineChecksPerformed = true,
            PendingUpdates = [new PendingUpdateItem { Name = "PowerShell", Id = "Microsoft.PowerShell", Source = "WinGet", CurrentVersion = "7.6.11.0", AvailableVersion = "7.7.1.0" }]
        },
        Diagnostics = new DiagnosticsReport
        {
            CacheFootprints = [new CacheFootprintItem { Category = "npm cache", Path = @"C:\Users\bob\AppData\Local\npm-cache", SizeMb = 380.2, IsSafeCache = true, RiskLevel = SafetyClassification.Routine }]
        },
        Findings =
        [
            new DiagnosticFinding
            {
                RuleId = "path.shadow",
                Category = "Environment",
                Severity = FindingSeverity.High,
                Title = "Shadowed command",
                PlainSummary = @"Located at C:\Users\bob\bin\tool.exe",
                Recommendation = "Run PATH cleanup",
                TechnicalDetails = "token=super_secret_token_999"
            }
        ]
    };
}
