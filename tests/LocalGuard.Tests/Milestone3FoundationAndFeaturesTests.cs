using System.Net;
using System.Text;
using LocalGuard.Broker;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform.Universal;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Milestone3FoundationAndFeaturesTests
{
    [Fact]
    public void ArchitectureBoundaries_CoreAndBrokerEnforceStrictLayering()
    {
        var coreRefs = typeof(LocalGuardDb).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        Assert.DoesNotContain("LocalGuard.Platform", coreRefs);
        Assert.DoesNotContain("LocalGuard.App", coreRefs);
        Assert.DoesNotContain("LocalGuard.Broker", coreRefs);
        Assert.DoesNotContain(coreRefs, n => n.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase));

        var brokerRefs = typeof(BrokerExecutor).Assembly
            .GetReferencedAssemblies()
            .Select(a => a.Name ?? string.Empty)
            .ToList();

        Assert.Contains("LocalGuard.Core", brokerRefs);
        Assert.DoesNotContain("LocalGuard.App", brokerRefs);
        Assert.DoesNotContain("LocalGuard.Platform", brokerRefs);
    }

    [Fact]
    public void SchemaMigrator_UpgradesLegacyV1DatabasePreservingSnapshotsAndEnablesV2Crud()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-m3-db-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var dbPath = Path.Combine(tempDir, "legacy-v1.db");

        try
        {
            // Seed a legacy v1 schema manually without schema_migrations / manifest_baselines / cleanup_history
            using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
            {
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE scan_snapshots (
                        id TEXT PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        overall_status INTEGER NOT NULL,
                        app_count INTEGER NOT NULL,
                        finding_count INTEGER NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    );
                    CREATE TABLE audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp_utc TEXT NOT NULL,
                        source TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        privilege_level TEXT NOT NULL,
                        result TEXT NOT NULL,
                        verification_status TEXT NOT NULL,
                        details TEXT NOT NULL
                    );
                    CREATE TABLE app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_utc TEXT NOT NULL
                    );
                    INSERT INTO app_settings (key, value, updated_utc)
                    VALUES ('legacy.setting', 'preserved-value', '2026-01-01T00:00:00Z');
                    """;
                cmd.ExecuteNonQuery();
            }

            var db = new LocalGuardDb(dbPath);
            db.SaveSnapshot(new DeviceScanSnapshot
            {
                Id = "snap-after-upgrade",
                MachineName = "WORKSTATION",
                OsPlatform = "Windows",
                OverallStatus = HealthStatus.Healthy
            });

            Assert.Equal(SchemaMigrator.CurrentSchemaVersion, db.GetSchemaVersion());
            Assert.Equal("preserved-value", db.GetSetting("legacy.setting"));
            Assert.NotNull(db.GetLatestSnapshot());

            db.SaveManifestBaseline("base-1", "Clean Baseline", "Windows", """{"schema":"localguard.manifest.v1","packages":[]}""");
            var baselines = db.GetManifestBaselines();
            Assert.Single(baselines);
            Assert.Equal("Clean Baseline", baselines[0].Name);
            Assert.NotNull(db.GetManifestBaseline("base-1"));

            db.AppendCleanupHistory(new CleanupHistoryRecord
            {
                Category = "npm-cache, pip-cache",
                ReclaimedMb = 142.5,
                ItemsRemoved = 38,
                Details = "Cleaned safe developer caches"
            });
            var history = db.GetRecentCleanupHistory(10);
            Assert.Single(history);
            Assert.Equal(142.5, history[0].ReclaimedMb);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void BrokerValidation_ValidatesAllMilestone3ActionsFailClosed()
    {
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.EnableDefenderPuaProtection }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.DisableSmbV1 }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.EnableFirewallAllProfiles }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.OptimizeSystemDrive }).IsValid);
        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest { Action = BrokerActionId.CleanupWindowsTempAndDeliveryOpt }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetInstallPackage,
            TargetId = "7zip.7zip",
            TargetVersion = "24.09"
        }).IsValid);

        Assert.True(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ChocoInstallPackage,
            TargetId = "git.install",
            TargetVersion = null
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetInstallPackage,
            TargetId = "7zip.7zip && calc.exe"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ChocoInstallPackage,
            TargetId = "git.install",
            TargetVersion = "2.47.0; whoami"
        }).IsValid);

        Assert.False(BrokerExecutor.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.WingetInstallPackage,
            TargetId = "../evil"
        }).IsValid);
    }

    [Fact]
    public void SoftwareIdentityResolver_ResolvesExpandedConsumerAndDevIdentitiesAndOverlaps()
    {
        var apps = new List<InstalledApplication>
        {
            new() { Name = "Google Chrome", PackageId = "Google.Chrome", Version = "131.0", Source = "WinGet" },
            new() { Name = "Google Chrome", PackageId = "googlechrome", Version = "131.0", Source = "Chocolatey" },
            new() { Name = "7-Zip 24.09 (x64)", PackageId = "7zip.7zip", Version = "24.09", Source = "WinGet" },
            new() { Name = "7-Zip", PackageId = "7zip", Version = "24.08", Source = "Scoop" },
            new() { Name = "PuTTY", PackageId = "PuTTY.PuTTY", Version = "0.80", Source = "WinGet" },
            new() { Name = "Tailscale", PackageId = "Tailscale.Tailscale", Version = "1.78", Source = "WinGet" },
            new() { Name = "Microsoft PowerToys", PackageId = "Microsoft.PowerToys", Version = "0.87.1", Source = "WinGet" },
            new() { Name = "Go Programming Language", PackageId = "GoLang.Go", Version = "1.23.4", Source = "WinGet" }
        };

        var overlaps = SoftwareIdentityResolver.DetectOverlaps(apps);

        Assert.Equal("chrome", apps[0].CanonicalId);
        Assert.Equal("chrome", apps[1].CanonicalId);
        Assert.Equal("7zip", apps[2].CanonicalId);
        Assert.Equal("putty", apps[4].CanonicalId);
        Assert.Equal("tailscale", apps[5].CanonicalId);
        Assert.Equal("powertoys", apps[6].CanonicalId);
        Assert.Equal("go", apps[7].CanonicalId);

        Assert.Contains(overlaps, o => o.CanonicalId == "chrome");
        Assert.Contains(overlaps, o => o.CanonicalId == "7zip");
    }

    [Fact]
    public async Task LocalAdvisoryService_ChecksVersionRulesWholeWordKevAndMockedOsv()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-adv-m3-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var kevPath = Path.Combine(tempDir, "cisa-kev.json");

        try
        {
            await File.WriteAllTextAsync(kevPath, """
                {
                  "vulnerabilities": [
                    {
                      "cveID": "CVE-2024-99999",
                      "vendorProject": "Acme",
                      "product": "Edge",
                      "vulnerabilityName": "Acme Edge Issue",
                      "requiredAction": "Update Edge"
                    }
                  ]
                }
                """);

            var service = new LocalAdvisoryService(kevPath);

            var vulnInventory = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication { Name = "PuTTY", PackageId = "PuTTY.PuTTY", CanonicalId = "putty", Version = "0.80", Source = "WinGet" },
                    new InstalledApplication { Name = "PuTTY", PackageId = "PuTTY.PuTTY", CanonicalId = "putty", Version = "0.81", Source = "Scoop" },
                    // "Knowledge" contains "edge" as a substring — whole-word matcher must NOT match it!
                    new InstalledApplication { Name = "Knowledge Base Viewer", Publisher = "Example", Version = "1.0", Source = "WindowsRegistry" },
                    new InstalledApplication { Name = "lodash", PackageId = "lodash", Version = "4.17.20", Source = "npm" }
                ]
            };

            const string osvResponse = """
                {
                  "results": [
                    {
                      "vulns": [
                        { "id": "GHSA-jf85-cpcp-j695" }
                      ]
                    }
                  ]
                }
                """;

            using var handler = new StubHttpMessageHandler(osvResponse);
            using var httpClient = new HttpClient(handler);

            var (ok, osvCount, _) = await service.RefreshOsvAdvisoriesAsync(vulnInventory, httpClient);
            Assert.True(ok);
            Assert.Equal(1, osvCount);

            var (matches, _) = service.EvaluateAdvisories(vulnInventory, new OsInfo { LifecycleStatus = OsLifecycleStatus.Supported });

            Assert.Contains(matches, m => m.AdvisoryId == "CVE-2024-31497" && m.InstalledVersion == "0.80");
            Assert.DoesNotContain(matches, m => m.AdvisoryId == "CVE-2024-31497" && m.InstalledVersion == "0.81");
            Assert.DoesNotContain(matches, m => m.ProductName == "Knowledge Base Viewer");
            Assert.Contains(matches, m => m.AdvisoryId == "GHSA-jf85-cpcp-j695" && m.Confidence == AdvisoryConfidence.High);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void PathRepairService_DeduplicatesAndPrunesMissingDirectoriesSafely()
    {
        var sep = OperatingSystem.IsWindows() ? ';' : ':';
        var toolGit = OperatingSystem.IsWindows() ? @"C:\Tools\Git\cmd" : "/tools/git/cmd";
        var toolGitDup = OperatingSystem.IsWindows() ? @"c:\tools\git\cmd" : "/TOOLS/GIT/CMD";
        var missingDir = OperatingSystem.IsWindows() ? @"C:\Missing\Folder" : "/missing/folder";
        var toolNode = OperatingSystem.IsWindows() ? @"C:\Tools\Node" : "/tools/node";

        var raw = string.Join(sep, [toolGit, missingDir, toolGitDup, toolNode]);
        var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { toolGit, toolNode };

        var (cleaned, dupes, missing, removed) = PathRepairService.BuildCleanedPath(raw, existing.Contains, ignoreCase: true);

        Assert.Equal(1, dupes);
        Assert.Equal(1, missing);
        Assert.Equal(2, removed.Count);
        Assert.Equal($"{toolGit}{sep}{toolNode}", cleaned);
    }

    [Fact]
    public void WorkstationManifestService_BuildsParsesAndComputesDriftAccurately()
    {
        var baselineSnapshot = new DeviceScanSnapshot
        {
            OsInfo = new OsInfo { Platform = "Windows", Edition = "Windows 11 Pro", Architecture = "X64" },
            SoftwareInventory = new SoftwareInventory
            {
                DetectedManagers = ["WinGet", "npm"],
                Applications =
                [
                    new InstalledApplication { Name = "Git", PackageId = "Git.Git", Version = "2.47.0", Source = "WinGet", CanonicalId = "git" },
                    new InstalledApplication { Name = "7-Zip", PackageId = "7zip.7zip", Version = "24.08", Source = "WinGet", CanonicalId = "7zip" },
                    new InstalledApplication { Name = "Legacy Notepad Registry Only", Version = "1.0", Source = "WindowsRegistry" }
                ]
            }
        };

        var manifest = WorkstationManifestService.CreateFromSnapshot(baselineSnapshot);
        var json = WorkstationManifestService.SerializeManifest(manifest);
        var parsed = WorkstationManifestService.ParseManifestJson(json);

        Assert.NotNull(parsed);
        Assert.Equal(2, parsed!.Packages.Count); // WindowsRegistry omitted from portable manifest

        var currentInventory = new SoftwareInventory
        {
            Applications =
            [
                new InstalledApplication { Name = "7-Zip", PackageId = "7zip.7zip", Version = "24.09", Source = "WinGet", CanonicalId = "7zip" },
                new InstalledApplication { Name = "OpenAI Codex", PackageId = "@openai/codex", Version = "0.200.0", Source = "npm" }
            ]
        };

        var drift = WorkstationManifestService.Compare(parsed, currentInventory, "Workstation Gold");

        Assert.Single(drift.MissingPackages);
        Assert.Equal("Git.Git", drift.MissingPackages[0].Id);
        Assert.True(drift.MissingPackages[0].CanAutoInstall);

        Assert.Single(drift.VersionDrifts);
        Assert.Equal("24.08", drift.VersionDrifts[0].BaselineVersion);
        Assert.Equal("24.09", drift.VersionDrifts[0].CurrentVersion);

        Assert.Single(drift.ExtraPackages);
        Assert.Equal("@openai/codex", drift.ExtraPackages[0].Id);
    }

    private sealed class StubHttpMessageHandler(string responseBody) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var msg = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responseBody, Encoding.UTF8, "application/json")
            };
            return Task.FromResult(msg);
        }
    }
}
