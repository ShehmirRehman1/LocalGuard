#if DEBUG
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

public sealed partial class MainViewModel
{
    /// <summary>Shows a made-up PC, for pictures of the app. Reads nothing from this PC and saves nothing.</summary>
    public void LoadSyntheticDemoSnapshot()
    {
        var calendar = DemoApp("Quill Calendar", "4.2.0", "WinGet");
        var calendarAgain = DemoApp("Quill Calendar", "4.0.1", "Chocolatey");
        ApplySnapshot(new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow, MachineName = "DEMO-PC", UserName = "user", OsPlatform = "Windows", DurationMs = 4200, OverallStatus = HealthStatus.Critical,
            Coverage = new ScanCoverage
            {
                Checks = [.. new[] { "os.identity", "os.uptime", "hardware.memory", "hardware.drives", "hardware.graphics", "security.firewall", "security.startup", "security.tasks", "software.ai-tools", "software.duplicates", "recovery.schedule" }.Select(id => ScanCheckCatalog.Find(id)!).Select(c => new CheckRecord { Id = c.Id, Title = c.Title, Area = c.Area, Limit = c.Limit, Outcome = CheckOutcome.Ok })]
            },
            OsInfo = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Version = "24H2", Build = "26100", Uptime = new TimeSpan(3, 42, 0), LifecycleStatus = OsLifecycleStatus.Supported },
            HardwareInfo = DemoHardware(),
            SecurityPosture = new SecurityPosture
            {
                Checks =
                [
                    DemoCheck("firewall", "Windows Firewall", "It is off for public networks.", HealthStatus.Critical, BrokerActionId.EnableFirewallAllProfiles),
                    DemoCheck("defender.pua", "Unwanted app blocking", "Unwanted apps are only written down.", HealthStatus.AttentionRequired, BrokerActionId.EnableDefenderPuaProtection),
                    DemoCheck("smartscreen", "Unknown app warning (SmartScreen)", "It is on."),
                    DemoCheck("uac", "Question before big changes (UAC)", "It is on."),
                    DemoCheck("secureboot", "Secure start (Secure Boot)", "It is on."),
                    DemoCheck("tpm", "Security chip (TPM)", "It is ready."),
                    DemoCheck("bitlocker", "Drive encryption (BitLocker)", "Drive C is encrypted."),
                    DemoCheck("hvci", "Protected memory (Core Isolation)", "It is on."),
                    DemoCheck("lsa.protection", "Protected sign-in secrets (LSA)", "They are protected."),
                    DemoCheck("rdp", "Remote control (Remote Desktop)", "It is off.")
                ],
                ExtraProtections = [.. LocalGuard.Core.Security.ProtectionCatalog.All.Where(p => p.IsExtra).Select((p, i) => new ExtraProtection { Id = p.Id, IsOn = i % 3 != 0, CurrentValue = 0 })],
                StartupEntries = [new StartupEntry { Name = "Harbor Mail" }, new StartupEntry { Name = "Orchard Music" }, new StartupEntry { Name = "Tidepool Backup" }],
                AdvisoryMatches =
                [
                    new VulnerabilityAdvisoryMatch
                    {
                        AdvisoryId = "CVE-2026-0001", ProductName = "Papyrus Reader", InstalledVersion = "11.2", PackageId = "Papyrus Reader", Confidence = AdvisoryConfidence.High, Severity = FindingSeverity.Critical,
                        Summary = "A prepared document could take over the PC.", CveIds = ["CVE-2026-0001", "CVE-2026-0002"], ExploitedCveIds = ["CVE-2026-0001"], FixedInVersion = "11.4", FixState = HoleFixState.UpdateClosesIt,
                        FoundUtc = DateTimeOffset.UtcNow.AddDays(-1)
                    }
                ],
                ClosedHoles =
                [
                    new ClosedHoleGroup
                    {
                        ProductName = "Comet Browser", FromVersion = "141.0", ToVersion = "143.0", Outcome = HoleOutcome.VersionChanged, FoundUtc = DateTimeOffset.UtcNow.AddDays(-9), ClosedUtc = DateTimeOffset.UtcNow.AddDays(-2),
                        CveIds = ["CVE-2026-0003", "CVE-2026-0004"]
                    }
                ]
            },
            SoftwareInventory = new SoftwareInventory
            {
                DetectedManagers = ["WinGet", "Chocolatey", "npm"],
                Applications =
                [
                    calendar, calendarAgain, DemoApp("Papyrus Reader", "11.2", "WinGet"), DemoApp("Comet Browser", "143.0", "WinGet"), DemoApp("Harbor Mail", "7.1", "WinGet"), DemoApp("Lumen Photos", "3.8", "MicrosoftStore"),
                    DemoApp("Orchard Music", "12.0", "MicrosoftStore"), DemoApp("Slate Notes", "2.6", "WinGet"), DemoApp("Tidepool Backup", "5.3", "Windows Registry"), DemoApp("Wren Video", "9.9", "WinGet")
                ],
                Overlaps = [new SoftwareOverlap { CanonicalId = "quill calendar", DisplayName = "Quill Calendar", Installations = [calendar, calendarAgain], Explanation = "It is installed twice.", Recommendation = "Keep the newer copy." }]
            },
            RecoveryInfo = new RecoveryInfo
            {
                SystemRestoreEnabled = true, PlannedRuns = [new PlannedRun(true, DayOfWeek.Sunday, "10:00")],
                RestorePoints = [new RestorePointInfo { SequenceNumber = 1, Description = "Before 4 updates", CreationTimeUtc = DateTimeOffset.UtcNow.AddDays(-2) }]
            },
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                PendingUpdates =
                [
                    DemoUpdate("Papyrus Reader", "11.2", "11.4", "WinGet"), DemoUpdate("Harbor Mail", "7.1", "7.2", "WinGet"), DemoUpdate("Slate Notes", "2.6", "2.7", "WinGet"), DemoUpdate("Wren Video", "9.9", "10.0", "WinGet"),
                    DemoUpdate("Lumen Photos", "3.8", "3.9", "MicrosoftStore"), DemoUpdate("typescript", "5.8.2", "5.9.0", "npm")
                ]
            },
            Diagnostics = new DiagnosticsReport
            {
                CacheFootprints =
                [
                    DemoCache("browser", "Web browsers", 1840), DemoCache("temp", "Old temporary files", 960), DemoCache("app-caches", "Apps", 720), DemoCache("npm-cache", "npm downloads", 410), DemoCache("graphics", "Prepared graphics of games", 350)
                ]
            },
            Findings =
            [
                new DiagnosticFinding
                {
                    RuleId = "software.overlap.quill calendar", Severity = FindingSeverity.Medium, Category = "Apps", Title = "Quill Calendar is installed twice",
                    PlainSummary = "WinGet and Chocolatey each installed one.", Recommendation = "Keep the newer copy."
                }
            ]
        }, null);
    }

    private static InstalledApplication DemoApp(string name, string version, string source) => new() { Name = name, PackageId = name, Version = version, Source = source, CanonicalId = name.ToLowerInvariant(), Publisher = "Example Ltd" };

    private static PendingUpdateItem DemoUpdate(string name, string from, string to, string source) =>
        new() { Name = name, Id = name, CurrentVersion = from, AvailableVersion = to, Source = source, ReleasedUtc = DateTimeOffset.UtcNow.AddDays(-12) };

    private static SecurityCheckResult DemoCheck(string id, string title, string text, HealthStatus status = HealthStatus.Healthy, BrokerActionId? fix = null) => new() { Id = id, Title = title, PlainSummary = text, Status = status, SuggestedBrokerAction = fix };

    private static CacheFootprintItem DemoCache(string id, string name, double size) => new() { CategoryId = id, Category = name, Exists = true, SizeMb = size, IsSafeCache = true };

    private static HardwareInfo DemoHardware() => new()
    {
        Manufacturer = "Example Computers", Model = "Desk 16", CpuName = "8-Core Processor", LogicalCores = 16, CpuUtilizationPercent = 14, TotalMemoryGb = 32, AvailableMemoryGb = 20.6, MemoryUtilizationPercent = 36,
        Disks =
        [
            new DiskHealthInfo { Name = "Example SSD", MediaType = "SSD", BusType = "NVMe", HealthStatusText = "Healthy", Status = HealthStatus.Healthy, TotalSizeGb = 931.5, WearPercent = 3, TemperatureCelsius = 41 },
            new DiskHealthInfo { Name = "Volume C:", MediaType = "NTFS", IsLogicalVolume = true, HealthStatusText = "Healthy", Status = HealthStatus.Healthy, TotalSizeGb = 930.4, FreeSpaceGb = 612.4 }
        ]
    };
}
#endif
