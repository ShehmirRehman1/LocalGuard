#if DEBUG
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Models;

namespace LocalGuard.App.ViewModels;

public sealed partial class MainViewModel
{
    /// <summary>
    /// Populates the UI with a 100% fictional, in-memory snapshot for privacy-safe showcase screenshots.
    /// Never reads host hardware or writes to the local SQLite database.
    /// </summary>
    public void LoadSyntheticDemoSnapshot()
    {
        var pythonWinGet = new InstalledApplication { Name = "Python 3.13", PackageId = "Python.Python.3.13", Version = "3.13.3", Source = "WinGet", CanonicalId = "python", Publisher = "Python Software Foundation" };
        var pythonChoco = new InstalledApplication { Name = "python3", PackageId = "python3", Version = "3.13.1", Source = "Chocolatey", CanonicalId = "python", Publisher = "Python Software Foundation" };
        var nodeWinGet = new InstalledApplication { Name = "Node.js", PackageId = "OpenJS.NodeJS.LTS", Version = "22.14.0", Source = "WinGet", CanonicalId = "nodejs", Publisher = "Node.js Foundation" };
        var nodeChoco = new InstalledApplication { Name = "nodejs-lts", PackageId = "nodejs-lts", Version = "22.12.0", Source = "Chocolatey", CanonicalId = "nodejs", Publisher = "Node.js Foundation" };

        var demo = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            MachineName = "DEMO-PC",
            UserName = "user",
            OsPlatform = "Windows",
            DurationMs = 4200,
            OverallStatus = HealthStatus.AttentionRequired,
            Coverage = new ScanCoverage
            {
                Checks = [.. new[] { "os.identity", "os.uptime", "hardware.memory", "hardware.drives", "hardware.graphics", "security.firewall", "security.startup", "security.tasks", "software.ai-tools", "software.duplicates", "recovery.schedule" }
                    .Select(id => ScanCheckCatalog.Find(id)!)
                    .Select(c => new CheckRecord { Id = c.Id, Title = c.Title, Area = c.Area, Limit = c.Limit, Outcome = CheckOutcome.Ok })]
            },
            OsInfo = new OsInfo
            {
                Platform = "Windows",
                Edition = "Windows 11 Pro",
                Version = "24H2",
                Build = "26100",
                Uptime = TimeSpan.FromHours(3) + TimeSpan.FromMinutes(42),
                PendingReboot = false,
                LifecycleStatus = OsLifecycleStatus.Supported
            },
            HardwareInfo = new HardwareInfo
            {
                Manufacturer = "ExampleCorp",
                Model = "Desktop Workstation",
                Motherboard = "Standard ATX System Board",
                BiosVendor = "ExampleCorp",
                BiosVersion = "1.20",
                BiosReleaseDate = "2025-06-15",
                CpuName = "8-Core Desktop Processor",
                LogicalCores = 16,
                CpuUtilizationPercent = 14,
                TotalMemoryGb = 32.0,
                AvailableMemoryGb = 20.6,
                MemoryUtilizationPercent = 36,
                Disks =
                [
                    new DiskHealthInfo
                    {
                        Name = "NVMe System SSD 1TB",
                        MediaType = "SSD",
                        BusType = "NVMe",
                        IsPhysicalDisk = true,
                        HealthStatusText = "Healthy",
                        Status = HealthStatus.Healthy,
                        TotalSizeGb = 931.5,
                        WearPercent = 3,
                        TemperatureCelsius = 41
                    },
                    new DiskHealthInfo
                    {
                        Name = "Volume C:",
                        MediaType = "NTFS",
                        IsLogicalVolume = true,
                        HealthStatusText = "Healthy",
                        Status = HealthStatus.Healthy,
                        TotalSizeGb = 930.4,
                        FreeSpaceGb = 612.4
                    }
                ],
                ThermalReadings =
                [
                    new ThermalReading { Sensor = "NVMe System SSD 1TB", Celsius = 41.5 }
                ]
            },
            SecurityPosture = new SecurityPosture
            {
                Checks =
                [
                    new SecurityCheckResult { Id = "av", Title = "Antivirus & Real-Time Protection", Status = HealthStatus.Healthy, PlainSummary = "Microsoft Defender real-time protection is active and definitions are current." },
                    new SecurityCheckResult { Id = "pua", Title = "Defender Tamper & PUA Protection", Status = HealthStatus.AttentionRequired, PlainSummary = "PUA Protection is set to Audit-Only mode (logs unwanted apps without blocking).", SuggestedBrokerAction = BrokerActionId.EnableDefenderPuaProtection, RecommendedActionText = "Enable PUA Protection" },
                    new SecurityCheckResult { Id = "fw", Title = "Windows Firewall", Status = HealthStatus.Healthy, PlainSummary = "Windows Firewall is enabled across Domain, Private, and Public profiles." },
                    new SecurityCheckResult { Id = "uac", Title = "User Account Control (UAC)", Status = HealthStatus.Healthy, PlainSummary = "User Account Control is active and prompts before elevation." },
                    new SecurityCheckResult { Id = "smartscreen", Title = "Microsoft Defender SmartScreen", Status = HealthStatus.Healthy, PlainSummary = "SmartScreen protection is active for downloaded apps and files." },
                    new SecurityCheckResult { Id = "secureboot", Title = "UEFI Secure Boot", Status = HealthStatus.Healthy, PlainSummary = "Secure Boot is enabled to verify trusted boot components." },
                    new SecurityCheckResult { Id = "tpm", Title = "Trusted Platform Module (TPM)", Status = HealthStatus.Unknown, PlainSummary = "TPM driver is registered; detailed TPM state requires administrator permissions." },
                    new SecurityCheckResult { Id = "bitlocker", Title = "Drive Encryption (BitLocker)", Status = HealthStatus.Healthy, PlainSummary = "BitLocker drive encryption is active on the Windows system drive." },
                    new SecurityCheckResult { Id = "hvci", Title = "Core Isolation (Memory Integrity)", Status = HealthStatus.Healthy, PlainSummary = "Memory Integrity (HVCI) is enabled to protect core Windows processes." },
                    new SecurityCheckResult { Id = "lsa", Title = "LSA Protection (RunAsPPL)", Status = HealthStatus.Healthy, PlainSummary = "Local Security Authority Protected Process Light is enabled." },
                    new SecurityCheckResult { Id = "smbv1", Title = "Legacy File Sharing (SMBv1)", Status = HealthStatus.Healthy, PlainSummary = "SMBv1 legacy protocol is disabled." },
                    new SecurityCheckResult { Id = "rdp", Title = "Remote Desktop Exposure", Status = HealthStatus.Healthy, PlainSummary = "Remote Desktop is turned off." },
                    new SecurityCheckResult { Id = "guest", Title = "Guest Account Status", Status = HealthStatus.Healthy, PlainSummary = "Built-in Guest account is disabled." },
                    new SecurityCheckResult { Id = "updates", Title = "Automatic Security Updates", Status = HealthStatus.Healthy, PlainSummary = "Windows Update service is active and configured." }
                ],
                ClosedHoles =
                [
                    new ClosedHoleGroup
                    {
                        ProductName = "Example Browser", FromVersion = "141.0", ToVersion = "143.0", Outcome = HoleOutcome.VersionChanged,
                        FoundUtc = DateTimeOffset.UtcNow.AddDays(-9), ClosedUtc = DateTimeOffset.UtcNow.AddDays(-2),
                        CveIds = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"], ExploitedCveIds = ["CVE-2026-0001"]
                    }
                ]
            },
            SoftwareInventory = new SoftwareInventory
            {
                DetectedManagers = ["WinGet", "Chocolatey", "npm", "pip"],
                Applications =
                [
                    pythonWinGet,
                    pythonChoco,
                    nodeWinGet,
                    nodeChoco,
                    new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.49.0", Source = "WinGet", CanonicalId = "git", Publisher = "The Git Development Community" },
                    new InstalledApplication { Name = "Visual Studio Code", PackageId = "Microsoft.VisualStudioCode", Version = "1.99.2", Source = "WinGet", CanonicalId = "vscode", Publisher = "Microsoft Corporation" },
                    new InstalledApplication { Name = "7-Zip", PackageId = "7zip.7zip", Version = "24.09", Source = "WinGet", CanonicalId = "7zip", Publisher = "Igor Pavlov" },
                    new InstalledApplication { Name = "PowerShell 7", PackageId = "Microsoft.PowerShell", Version = "7.5.1", Source = "WinGet", CanonicalId = "powershell", Publisher = "Microsoft Corporation" },
                    new InstalledApplication { Name = "Docker Desktop", PackageId = "Docker.DockerDesktop", Version = "4.40.0", Source = "WinGet", CanonicalId = "docker", Publisher = "Docker Inc." }
                ],
                Overlaps =
                [
                    new SoftwareOverlap
                    {
                        CanonicalId = "python",
                        DisplayName = "Python",
                        Installations = [pythonWinGet, pythonChoco],
                        Explanation = "Python is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause version mismatches or file conflicts.",
                        Recommendation = "Keep WinGet as your primary manager and pin or remove the Chocolatey copy."
                    },
                    new SoftwareOverlap
                    {
                        CanonicalId = "nodejs",
                        DisplayName = "Node.js",
                        Installations = [nodeWinGet, nodeChoco],
                        Explanation = "Node.js is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause PATH conflicts.",
                        Recommendation = "Keep WinGet as your primary manager and pin or remove the Chocolatey copy."
                    }
                ]
            },
            Diagnostics = new DiagnosticsReport
            {
                CacheFootprints =
                [
                    new CacheFootprintItem { CategoryId = "npm-cache", Category = "npm download cache", Path = "%LOCALAPPDATA%\\npm-cache", SizeMb = 185, IsSafeCache = true, IsSelectedForCleanup = true },
                    new CacheFootprintItem { CategoryId = "pip-cache", Category = "Python pip cache", Path = "%LOCALAPPDATA%\\pip\\Cache", SizeMb = 135, IsSafeCache = true, IsSelectedForCleanup = true }
                ],
                CommandShadows =
                [
                    new CommandShadow { Command = "python", WinningPath = "Python313\\python.exe", ShadowedPaths = ["Tools\\python\\python.exe"] },
                    new CommandShadow { Command = "node", WinningPath = "nodejs\\node.exe", ShadowedPaths = ["Tools\\node\\node.exe"] }
                ]
            },
            Findings =
            [
                new DiagnosticFinding
                {
                    RuleId = "software.overlap.python",
                    Severity = FindingSeverity.High,
                    Category = "Applications",
                    Title = "Multiple managers or conflicting installs for Python",
                    PlainSummary = "Python is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause version mismatches or file conflicts.",
                    Recommendation = "Choose one primary manager (for example, WinGet) and pin or remove the duplicate entry in the other manager."
                },
                new DiagnosticFinding
                {
                    RuleId = "software.overlap.nodejs",
                    Severity = FindingSeverity.High,
                    Category = "Applications",
                    Title = "Multiple managers or conflicting installs for Node.js",
                    PlainSummary = "Node.js is tracked by multiple package managers (WinGet, Chocolatey). Updating via both can cause PATH conflicts.",
                    Recommendation = "Choose one primary manager (for example, WinGet) and pin or remove the duplicate entry in the other manager."
                },
                new DiagnosticFinding
                {
                    RuleId = "diagnostics.path.shadowing",
                    Severity = FindingSeverity.Medium,
                    Category = "PATH",
                    Title = "2 command(s) shadowed across multiple PATH directories",
                    PlainSummary = "Multiple copies of the same command exist in your PATH; whichever appears first wins and updates to the other may not take effect.",
                    Recommendation = "Review shadowed commands in Cleanup & Repair → PATH & Environment."
                }
            ]
        };

        ApplySnapshot(demo, null);
    }
}
#endif
