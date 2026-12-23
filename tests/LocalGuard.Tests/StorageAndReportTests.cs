using System.IO.Compression;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using Xunit;

namespace LocalGuard.Tests;

public sealed class StorageAndReportTests
{
    [Fact]
    public void LocalGuardDb_SavesPrunesRedactsAndDiffsSnapshots()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-db-{Guid.NewGuid():N}.db");
        try
        {
            var db = new LocalGuardDb(dbPath);
            db.Initialize();

            db.SetMaintenanceProfile(MaintenanceProfile.Developer);
            Assert.Equal(MaintenanceProfile.Developer, db.GetMaintenanceProfile());

            db.SetExcludedPackageIds(["pkg.one", "pkg.two", "pkg.one"]);
            Assert.Equal(2, db.GetExcludedPackageIds().Count);

            var s1 = new DeviceScanSnapshot
            {
                Id = "snap-1",
                TimestampUtc = DateTimeOffset.UtcNow.AddMinutes(-10),
                OverallStatus = HealthStatus.AttentionRequired,
                SoftwareInventory = new SoftwareInventory
                {
                    Applications =
                    [
                        new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.48.0", Source = "WinGet" },
                        new InstalledApplication { Name = "OldTool", PackageId = "old", Version = "1.0", Source = "npm" }
                    ]
                },
                Findings = [new DiagnosticFinding { RuleId = "os.pending-reboot", Title = "Restart pending", Severity = FindingSeverity.Medium }]
            };

            var s2 = new DeviceScanSnapshot
            {
                Id = "snap-2",
                TimestampUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
                OverallStatus = HealthStatus.Healthy,
                SoftwareInventory = new SoftwareInventory
                {
                    Applications =
                    [
                        new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.49.0", Source = "WinGet" },
                        new InstalledApplication { Name = "NewTool", PackageId = "new", Version = "1.2", Source = "npm" }
                    ]
                }
            };

            var s3 = new DeviceScanSnapshot { Id = "snap-3", TimestampUtc = DateTimeOffset.UtcNow, OverallStatus = HealthStatus.Healthy };

            db.SaveSnapshot(s1, maxRetained: 2);
            db.SaveSnapshot(s2, maxRetained: 2);
            db.SaveSnapshot(s3, maxRetained: 2);

            var recent = db.GetRecentSnapshots(10);
            Assert.Equal(2, recent.Count);
            Assert.Equal("snap-3", recent[0].Id);

            db.AppendAudit(new AuditRecord
            {
                Source = "Test",
                Action = "ProxyCheck",
                Target = "https://user:topsecret@proxy.local:8080",
                Result = "OK",
                Details = "Bearer abcdefgh12345678"
            });

            var audits = db.GetRecentAuditEvents(10);
            Assert.Single(audits);
            Assert.DoesNotContain("topsecret", audits[0].Target);
            Assert.DoesNotContain("abcdefgh12345678", audits[0].Details);

            var diff = SnapshotDiffService.Compare(s1, s2);
            Assert.Single(diff.AddedApplications);
            Assert.Single(diff.RemovedApplications);
            Assert.Single(diff.UpdatedApplications);
            Assert.Single(diff.ResolvedFindings);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
        }
    }

    [Fact]
    public void ReportExporter_GeneratesHtmlJsonCsvMarkdownAndSupportBundleZip()
    {
        var zipPath = Path.Combine(Path.GetTempPath(), $"lg-bundle-{Guid.NewGuid():N}.zip");
        try
        {
            var snapshot = new DeviceScanSnapshot
            {
                MachineName = "TEST-PC",
                OsInfo = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", LifecycleStatus = OsLifecycleStatus.Supported },
                OverallStatus = HealthStatus.AttentionRequired,
                SoftwareInventory = new SoftwareInventory
                {
                    Applications = [new InstalledApplication { Name = "App, Inc.", PackageId = "app.inc", Version = "1.0", Source = "WinGet" }]
                },
                Findings =
                [
                    new DiagnosticFinding
                    {
                        RuleId = "test.rule",
                        Category = "Security",
                        Severity = FindingSeverity.High,
                        Title = "Test Finding",
                        PlainSummary = "Summary text",
                        TechnicalDetails = "token=superSecretToken123"
                    }
                ]
            };

            var html = ReportExporter.ExportHtml(ReportData.Create(snapshot, []));
            Assert.Contains("LocalGuard Device Health", html);
            Assert.DoesNotContain("http://", html);
            Assert.DoesNotContain("https://", html);
            Assert.DoesNotContain("superSecretToken123", html);

            var csv = ReportExporter.ExportCsvInventory(ReportData.Create(snapshot, []));
            Assert.Contains("\"App, Inc.\",app.inc,1.0,WinGet", csv);

            var md = ReportExporter.ExportMarkdownSummary(ReportData.Create(snapshot, []));
            Assert.Contains("# LocalGuard report", md);
            Assert.DoesNotContain("superSecretToken123", md);

            ReportExporter.ExportSupportBundleZip(zipPath, ReportData.Create(snapshot, []), [], snapshot.MachineName, "someone");
            Assert.True(File.Exists(zipPath));
            using var zip = ZipFile.OpenRead(zipPath);
            Assert.Contains(zip.Entries, e => e.Name == "report.html");
            Assert.Contains(zip.Entries, e => e.Name == "report.json");
            Assert.Contains(zip.Entries, e => e.Name == "apps.csv");
            Assert.Contains(zip.Entries, e => e.Name == "short-report.md");
            Assert.Contains(zip.Entries, e => e.Name == "log.jsonl");
        }
        finally
        {
            try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
        }
    }
}
