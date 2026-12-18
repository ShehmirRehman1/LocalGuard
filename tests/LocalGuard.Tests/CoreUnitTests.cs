using System.Security.Cryptography;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Trends;
using Xunit;

namespace LocalGuard.Tests;

public sealed class CoreUnitTests
{
    [Fact]
    public void SecretRedactor_RedactsUrlsBearerTokensApiKeysAndPasswords()
    {
        var raw = "proxy=https://alice:s3cr3tPass@proxy.corp.local:8080 Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 key=sk-1234567890abcdef1234 password=mySecretValue";
        var redacted = SecretRedactor.Redact(raw);

        Assert.DoesNotContain("s3cr3tPass", redacted);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", redacted);
        Assert.DoesNotContain("sk-1234567890abcdef1234", redacted);
        Assert.DoesNotContain("mySecretValue", redacted);
        Assert.Contains("https://***:***@proxy.corp.local:8080", redacted);
        Assert.Contains("Bearer [REDACTED]", redacted);
        Assert.Contains("[REDACTED_KEY]", redacted);
    }

    [Fact]
    public void SoftwareIdentityResolver_DetectsCrossManagerAndOpenCodeOverlaps()
    {
        var apps = new List<InstalledApplication>
        {
            new() { Name = "Python 3.14.7", PackageId = "Python.Python.3.14", Version = "3.14.7", Source = "WinGet" },
            new() { Name = "python314", PackageId = "python314", Version = "3.14.7", Source = "Chocolatey" },
            new() { Name = "@opencode/cli", PackageId = "@opencode/cli", Version = "2.3.2", Source = "npm" },
            new() { Name = "opencode-ai", PackageId = "opencode-ai", Version = "2.4.0", Source = "npm" },
            new() { Name = "Visual Studio Code", PackageId = "Microsoft.VisualStudioCode", Version = "1.99.0", Source = "WinGet" }
        };

        var overlaps = SoftwareIdentityResolver.DetectOverlaps(apps);

        Assert.Contains(overlaps, o => o.CanonicalId == "python");
        Assert.Contains(overlaps, o => o.CanonicalId == "opencode");
        Assert.DoesNotContain(overlaps, o => o.CanonicalId == "vscode");
    }

    [Fact]
    public void DiagnosticRuleEngine_EscalatesStatusDeterministically()
    {
        var healthySnapshot = new DeviceScanSnapshot
        {
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Healthy, PlainSummary = "OK" }]
            }
        };

        var (healthyStatus, healthyFindings) = DiagnosticRuleEngine.Evaluate(healthySnapshot);
        Assert.Equal(HealthStatus.Healthy, healthyStatus);
        Assert.Empty(healthyFindings);

        var criticalSnapshot = new DeviceScanSnapshot
        {
            SecurityPosture = new SecurityPosture
            {
                Checks = [new SecurityCheckResult { Id = "firewall", Title = "Firewall", Status = HealthStatus.Critical, PlainSummary = "Disabled" }]
            },
            HardwareInfo = new HardwareInfo
            {
                Disks = [new DiskHealthInfo { Name = "C:", TotalSizeGb = 100, FreeSpaceGb = 8, Status = HealthStatus.Healthy, HealthStatusText = "Healthy" }]
            }
        };

        var (criticalStatus, criticalFindings) = DiagnosticRuleEngine.Evaluate(criticalSnapshot);
        Assert.Equal(HealthStatus.Critical, criticalStatus);
        Assert.Contains(criticalFindings, f => f.Severity == FindingSeverity.Critical);
        Assert.Contains(criticalFindings, f => f.RuleId.StartsWith("hardware.disk.low-space."));
    }

    [Fact]
    public void OsLifecycleEvaluator_DetectsWin10EolAndWin11Supported()
    {
        var win10 = new OsInfo { Platform = "Windows", Edition = "Windows 10 Home", Version = "22H2", Build = "19045.5011" };
        OsLifecycleEvaluator.Evaluate(win10, new DateOnly(2026, 12, 17));
        Assert.Equal(OsLifecycleStatus.EndOfLife, win10.LifecycleStatus);

        var win11 = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Version = "25H2", Build = "26200.1000" };
        OsLifecycleEvaluator.Evaluate(win11, new DateOnly(2026, 12, 17));
        Assert.Equal(OsLifecycleStatus.Supported, win11.LifecycleStatus);
    }

    [Fact]
    public void LocalAdvisoryService_DetectsEolSoftwareAndCachedCisaKev()
    {
        var kevPath = Path.Combine(Path.GetTempPath(), $"lg-kev-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(kevPath, """
                {
                  "vulnerabilities": [
                    {
                      "cveID": "CVE-2026-99999",
                      "vendorProject": "AcmeCorp",
                      "product": "AcmeWidgetPro",
                      "vulnerabilityName": "AcmeWidgetPro RCE",
                      "requiredAction": "Update AcmeWidgetPro immediately."
                    }
                  ]
                }
                """);

            var svc = new LocalAdvisoryService(kevPath);
            var inv = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication { Name = "Python 3.9.18", Version = "3.9.18", Source = "WinGet", CanonicalId = "python" },
                    new InstalledApplication { Name = "AcmeWidgetPro Desktop", Version = "1.2.0", Publisher = "AcmeCorp", Source = "WindowsRegistry" }
                ]
            };

            var (matches, updated) = svc.EvaluateAdvisories(inv, new OsInfo { Platform = "Windows", LifecycleStatus = OsLifecycleStatus.Supported });
            Assert.NotNull(updated);
            Assert.Contains(matches, m => m.AdvisoryId == "EOL-PYTHON-PRE310" && m.Confidence == AdvisoryConfidence.High);
            Assert.Contains(matches, m => m.AdvisoryId == "CVE-2026-99999" && m.Confidence == AdvisoryConfidence.Suspected);
        }
        finally
        {
            try { if (File.Exists(kevPath)) File.Delete(kevPath); } catch { }
        }
    }

    [Fact]
    public void UpdatePlanner_PrioritizesPowerShellDefersLocksAndSkipsOverlaps()
    {
        var snapshot = new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication { Name = "Python 3.14", PackageId = "Python.Python.3.14", Source = "WinGet", CanonicalId = "python" },
                    new InstalledApplication { Name = "python314", PackageId = "python314", Source = "Chocolatey", CanonicalId = "python" }
                ]
            },
            Updates = new UpdateSummary
            {
                OnlineChecksPerformed = true,
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "python314", Id = "python314", Source = "Chocolatey", CurrentVersion = "3.14.0", AvailableVersion = "3.14.7" },
                    new PendingUpdateItem { Name = "Claude Code", Id = "@anthropic-ai/claude-code", Source = "npm", IsBlockedByRunningProcess = true, BlockingReason = "claude.exe running" },
                    new PendingUpdateItem { Name = "PowerShell", Id = "Microsoft.PowerShell", Source = "WinGet", CurrentVersion = "7.6.10", AvailableVersion = "7.6.11" },
                    new PendingUpdateItem { Name = "Vercel CLI", Id = "vercel", Source = "npm", CurrentVersion = "59.0", AvailableVersion = "60.0" }
                ]
            }
        };

        var plan = UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.Balanced, ["vercel"]);

        Assert.Equal("Microsoft.PowerShell", plan.Items[0].Update.Id);
        Assert.Equal(PlanItemDisposition.WillUpdate, plan.Items[0].Disposition);
        Assert.Equal(PlanItemDisposition.SkippedOverlap, plan.Items.First(i => i.Update.Id == "python314").Disposition);
        Assert.Equal(PlanItemDisposition.DeferredByLock, plan.Items.First(i => i.Update.Id == "@anthropic-ai/claude-code").Disposition);
        Assert.Equal(PlanItemDisposition.ExcludedByUser, plan.Items.First(i => i.Update.Id == "vercel").Disposition);

        var reproPlan = UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.Reproducible);
        Assert.Equal(0, reproPlan.ApprovedCount);
    }

    [Fact]
    public void TrendAnalysisService_DetectsBatteryAndFreeSpaceDeltas()
    {
        var older = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow.AddDays(-7),
            HardwareInfo = new HardwareInfo
            {
                Disks = [new DiskHealthInfo { Name = "Volume C:", TotalSizeGb = 500, FreeSpaceGb = 120 }],
                Battery = new BatteryHealthInfo { IsPresent = true, DesignCapacityMwh = 50000, FullChargeCapacityMwh = 46000 }
            }
        };
        var newer = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            HardwareInfo = new HardwareInfo
            {
                Disks = [new DiskHealthInfo { Name = "Volume C:", TotalSizeGb = 500, FreeSpaceGb = 95 }],
                Battery = new BatteryHealthInfo { IsPresent = true, DesignCapacityMwh = 50000, FullChargeCapacityMwh = 43000 }
            }
        };

        var trends = TrendAnalysisService.Analyze([newer, older]);
        Assert.Equal(2, trends.SnapshotsAnalyzed);
        Assert.Contains(trends.Indicators, i => i.Metric.Contains("Free space") && i.Direction == "Degrading");
        Assert.Contains(trends.Indicators, i => i.Metric == "Battery Wear" && i.Direction == "Degrading");
    }

    [Fact]
    public void OfflineLicenseService_VerifiesEcdsaSignatureAndRejectsTampering()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-lic-{Guid.NewGuid():N}.db");
        try
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pubKey = ecdsa.ExportSubjectPublicKeyInfo();

            var db = new LocalGuardDb(dbPath);
            var svc = new OfflineLicenseService(db, pubKey);

            Assert.Equal(LicenseTier.Personal, svc.GetCurrentEntitlement().Tier);
            Assert.True(svc.HasFeature(ProductFeature.MultiDeviceManifestExport));

            var token = OfflineLicenseService.SignPayload(new LicensePayload
            {
                LicenseId = "LIC-2026-001",
                HolderName = "Jane Doe",
                Tier = LicenseTier.Pro,
                IssuedUtc = DateTimeOffset.UtcNow.AddDays(-1),
                ExpiresUtc = DateTimeOffset.UtcNow.AddYears(1)
            }, ecdsa);

            var activated = svc.ActivateKey(token);
            Assert.True(activated.IsValid);
            Assert.Equal(LicenseTier.Pro, activated.Tier);
            Assert.True(svc.HasFeature(ProductFeature.MultiDeviceManifestExport));

            var tamperedResult = svc.ValidateKey(token[..^4] + "AAAA");
            Assert.False(tamperedResult.IsValid);
            Assert.Equal(LicenseTier.Personal, tamperedResult.Tier);

            var expiredToken = OfflineLicenseService.SignPayload(new LicensePayload
            {
                LicenseId = "LIC-2025-OLD",
                HolderName = "Jane Doe",
                Tier = LicenseTier.Pro,
                IssuedUtc = DateTimeOffset.UtcNow.AddYears(-2),
                ExpiresUtc = DateTimeOffset.UtcNow.AddDays(-1)
            }, ecdsa);
            var expiredResult = svc.ValidateKey(expiredToken);
            Assert.False(expiredResult.IsValid);
            Assert.Equal(LicenseTier.Personal, expiredResult.Tier);
        }
        finally
        {
            try { if (File.Exists(dbPath)) File.Delete(dbPath); } catch { }
        }
    }
}
