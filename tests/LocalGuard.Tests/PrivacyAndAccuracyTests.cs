using System.IO.Compression;
using System.Text;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

/// <summary>Exports must not leak personal details, and warnings must reflect real evidence.</summary>
public sealed class PrivacyAndAccuracyTests : IDisposable
{
    private const string Machine = "SAMPLE-PC01";
    private const string Person = "sampleperson";
    private const string Ip = "192.168.7.42";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"lg-priv-{Guid.NewGuid():N}");

    public PrivacyAndAccuracyTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* Cleanup */ }
    }

    public static TheoryData<string> TextExports => ["csv", "markdown", "text", "pdf", "json"];

    [Theory]
    [MemberData(nameof(TextExports))]
    public void Export_HidesPersonalDetails(string kind)
    {
        var text = Export(kind);
        AssertScrubbed(text, kind);
        Assert.Contains("7.6.11.0", text, StringComparison.Ordinal); // version numbers look like IP addresses and must survive
    }

    [Fact]
    public void SupportBundle_HidesPersonalDetailsInEveryFile()
    {
        var logger = new RotatingFileLogger(Path.Combine(_dir, "logs"));
        logger.Info("Test", $@"Scanned C:\Users\{Person}\Documents on {Machine}");
        var zipPath = Path.Combine(_dir, "bundle.zip");

        ReportExporter.ExportSupportBundleZip(zipPath, Snapshot(), Audit(), logger: logger);

        using var zip = ZipFile.OpenRead(zipPath);
        Assert.Contains(zip.Entries, e => e.Name == "application.jsonl");
        foreach (var entry in zip.Entries)
        {
            using var reader = new StreamReader(entry.Open());
            AssertScrubbed(reader.ReadToEnd(), entry.Name);
        }
    }

    [Fact]
    public void PrivilegedProbe_CorrectedReadErrors_AreNotReportedAsUncorrected()
    {
        var snap = new DeviceScanSnapshot
        {
            HardwareInfo = new HardwareInfo { Disks = [new DiskHealthInfo { Name = "Example SSD", IsPhysicalDisk = true }] }
        };

        Assert.True(PrivilegedProbeApplier.TryApplyJson(snap,
            "LOCALGUARD_PRIV_PROBE_JSON:{\"Disks\":[{\"FriendlyName\":\"Example SSD\",\"ReadErrorsTotal\":812,\"WriteErrorsTotal\":3,\"ReadErrorsUncorrected\":0,\"WriteErrorsUncorrected\":0}]}"));

        Assert.Equal(0, snap.HardwareInfo.Disks[0].ReadErrorsUncorrected);
        Assert.Equal(0, snap.HardwareInfo.Disks[0].WriteErrorsUncorrected);
    }

    [Fact]
    public void BuiltInAdvisories_NeverUseInventedCveNumbers()
    {
        var names = new[] { "Google Chrome", "Microsoft Edge", "Mozilla Firefox", "7-Zip", "WinRAR", "Git", "PuTTY", "WinSCP", "VLC media player", "curl" };
        var inventory = new SoftwareInventory
        {
            Applications = names.Select(n => new InstalledApplication { Name = n, Version = "0.70", Source = "WinGet" }).ToList()
        };

        var (matches, _) = new LocalAdvisoryService(Path.Combine(_dir, "kev.json")).EvaluateAdvisories(inventory, new OsInfo { LifecycleStatus = OsLifecycleStatus.Supported });

        Assert.Equal(names.Length, matches.Select(m => m.ProductName).Distinct().Count());
        Assert.All(matches.Where(m => m.AdvisoryId.StartsWith("CVE-", StringComparison.Ordinal)),
            m => Assert.Matches(@"^CVE-\d{4}-\d{4,}$", m.AdvisoryId));
    }

    [Fact]
    public void DistroPackageRevision_IsNotTreatedAsVulnerablePreRelease()
    {
        var inventory = new SoftwareInventory
        {
            Applications = [new InstalledApplication { Name = "curl", PackageId = "curl", Version = "8.11.0-1", Source = "apt" }]
        };
        var (matches, _) = new LocalAdvisoryService(Path.Combine(_dir, "kev.json")).EvaluateAdvisories(inventory, new OsInfo { LifecycleStatus = OsLifecycleStatus.Supported });
        Assert.Empty(matches);
    }

    [Theory]
    [InlineData("apt", "1.2.3-1", true)]
    [InlineData("apt", "8:7.1.1-47+dfsg-1ubuntu1", true)]
    [InlineData("apt", "0~20250101-1", true)]
    [InlineData("dnf", "1.2.3-4.fc40", true)]
    [InlineData("pacman", "7.1.1.47-1", true)]
    [InlineData("apt", "1.0~rc1-1", false)]
    [InlineData("dnf", "1.0-0.3.rc1.fc40", false)]
    [InlineData("npm", "1.2.3-1", false)] // SemVer: a dash really means pre-release here
    public void Planner_JudgesStabilityByEachManagersVersionRules(string source, string available, bool expectUpdate)
    {
        var plan = UpdatePlanner.BuildPlan(new DeviceScanSnapshot
        {
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                PendingUpdates = [new PendingUpdateItem { Name = "sample", Id = "sample", CurrentVersion = "0.9", AvailableVersion = available, Source = source }]
            }
        }, MaintenanceProfile.Conservative);

        Assert.Equal(expectUpdate, plan.Items[0].Disposition != PlanItemDisposition.SkippedByPolicy);
    }

    [Fact]
    public void DuplicatesPage_RecommendsTheCopyThePlannerKeepsUpdating()
    {
        var overlap = new SoftwareOverlap
        {
            CanonicalId = "git",
            DisplayName = "Git",
            Installations =
            [
                new InstalledApplication { Name = "git", PackageId = "git", Source = "Chocolatey", Version = "2.50.0" },
                new InstalledApplication { Name = "Git", PackageId = "Git.Git", Source = "WinGet", Version = "2.48.0" },
                new InstalledApplication { Name = "Git", PackageId = "Git.Git.Preview", Source = "WinGet", Version = "2.49.0" }
            ]
        };
        var plan = UpdatePlanner.BuildPlan(new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory { Overlaps = [overlap] },
            Updates = new UpdateSummary
            {
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "git", Id = "git", CurrentVersion = "2.50.0", AvailableVersion = "2.51.0", Source = "Chocolatey" },
                    new PendingUpdateItem { Name = "Git", Id = "Git.Git.Preview", CurrentVersion = "2.49.0", AvailableVersion = "2.51.0", Source = "WinGet" }
                ]
            }
        }, MaintenanceProfile.Balanced);

        var kept = Assert.Single(Assert.Single(ApplicationsViewModel.BuildOverlapRows([overlap])).Installations, i => i.IsRecommendedToKeep);

        Assert.Equal("Git.Git.Preview", kept.PackageId); // newest copy within the manager the planner prefers
        Assert.Equal(PlanItemDisposition.SkippedOverlap, plan.Items.Single(i => i.Update.Source == "Chocolatey").Disposition);
        Assert.NotEqual(PlanItemDisposition.SkippedOverlap, plan.Items.Single(i => i.Update.Source == kept.Source).Disposition);
    }

    private static string Export(string kind) => kind switch
    {
        "csv" => ReportExporter.ExportCsvInventory(Snapshot()),
        "markdown" => ReportExporter.ExportMarkdownSummary(Snapshot(), Audit()),
        "text" => ReportExporter.ExportPlainText(Snapshot(), Audit()),
        "pdf" => Encoding.Latin1.GetString(ReportExporter.ExportPdfBytes(Snapshot(), Audit())),
        _ => ReportExporter.ExportJson(Snapshot())
    };

    private static void AssertScrubbed(string text, string label)
    {
        foreach (var secret in new[] { Machine, Person, Ip })
        {
            var at = text.IndexOf(secret, StringComparison.OrdinalIgnoreCase);
            Assert.True(at < 0, $"{label} contains '{secret}' near: {(at < 0 ? "" : text[Math.Max(0, at - 80)..Math.Min(text.Length, at + 40)])}");
        }
    }

    private static List<AuditRecord> Audit() =>
        [new AuditRecord { Source = "Test", Action = "Export", Target = $@"C:\Users\{Person}\report.html", Reason = "r", Result = $"Saved on {Machine}" }];

    private static DeviceScanSnapshot Snapshot() => new()
    {
        MachineName = Machine,
        SoftwareInventory = new SoftwareInventory
        {
            Applications = [new InstalledApplication { Name = "Tool 7.6.11.0", PackageId = "tool", Version = "7.6.11.0", Source = "WinGet", InstallLocation = $@"C:\Users\{Person}\AppData\Local\Tool" }]
        },
        SecurityPosture = new SecurityPosture
        {
            Checks = [new SecurityCheckResult { Id = "c", Title = $"Check on {Machine}", PlainSummary = $@"Found C:\Users\{Person}\x" }],
            NetworkListeners = [new NetworkListenerEntry { LocalAddress = Ip, Port = 8080, ProcessName = "tool" }]
        },
        Findings =
        [
            new DiagnosticFinding
            {
                RuleId = "r", Category = "Test", Severity = FindingSeverity.Low, Title = $"Tool 7.6.11.0 on {Machine}",
                PlainSummary = $@"See C:\Users\{Person}\AppData", Recommendation = $"Check address: {Ip}"
            }
        ]
    };
}
