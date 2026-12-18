using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Diff;
using LocalGuard.Core.Graph;
using LocalGuard.Core.Identity;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Lifecycle;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Manifests;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Rules;
using LocalGuard.Core.Security;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Trends;
using Microsoft.Data.Sqlite;
using Xunit;

namespace LocalGuard.Tests;

public sealed class Phase3BCoreSecurityAndLogicTests : IDisposable
{
    private readonly string _tempDir;

    public Phase3BCoreSecurityAndLogicTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"LocalGuardPhase3B_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup lock contention on Windows
        }
    }

    [Fact]
    public void SecretRedactor_HandlesNullWhitespaceUrlsQuotedEnvAndPemKeys()
    {
        Assert.Equal(string.Empty, SecretRedactor.Redact(null));
        Assert.Equal(string.Empty, SecretRedactor.Redact(string.Empty));
        Assert.Equal("   ", SecretRedactor.Redact("   "));

        const string sample = """
            set OPENAI_API_KEY=sk-proj-secret1234567890
            "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
            url=https://alice:s3cr3tp4ss@proxy.corp:8443/feed?token=tok123&access_token=act456
            tokUrl=https://ghp_1234567890abcdef1234@github.com/org/repo.git
            git=ghp_1234567890abcdef1234567890abcdef1234
            aws=AKIAIOSFODNN7EXAMPLE
            json={"token":"mysecret999","path":"C:\\Users\\alice"}
            -----BEGIN PRIVATE KEY-----
            MIIEvgIBADANBgkqhkiG9w0BAQEF
            -----END PRIVATE KEY-----
            """;

        var redacted = SecretRedactor.Redact(sample);

        Assert.DoesNotContain("sk-proj-secret1234567890", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cr3tp4ss", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("tok123", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("act456", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("ghp_1234567890abcdef1234", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("AKIAIOSFODNN7EXAMPLE", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("MIIEvgIBADANBgkqhkiG9w0BAQEF", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("mysecret999", redacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_PRIVATE_KEY]", redacted, StringComparison.Ordinal);
        Assert.Contains("https://***:***@proxy.corp:8443", redacted, StringComparison.Ordinal);
        Assert.Contains("https://[REDACTED]@github.com/org/repo.git", redacted, StringComparison.Ordinal);
        Assert.Contains("\"Authorization\": \"Bearer [REDACTED]\"", redacted, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_KEY]", redacted, StringComparison.Ordinal);
        Assert.Contains("\"path\":\"C:\\\\Users\\\\alice\"", redacted, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("1.2.3+build.456", false)]
    [InlineData("1.2.3+gabcdef-1", false)]
    [InlineData("2.0.0-rc1", true)]
    [InlineData("2.0.0-beta.2", true)]
    [InlineData("2.0.0a1", true)]
    [InlineData("2.0.0b3", true)]
    [InlineData("2.0.0rc1", true)]
    [InlineData("2.0.0-0", true)]
    [InlineData("2025.01.15", false)]
    public void VersionStabilityFilter_ClassifiesSemVerBuildAndAttachedTags(string? version, bool expectedPreRelease)
    {
        Assert.Equal(expectedPreRelease, VersionStabilityFilter.IsPreReleaseVersion(version));
    }

    [Theory]
    [InlineData("WinGet:User", "Microsoft.VisualStudio.Code", "https://winget.run/pkg/Microsoft/VisualStudio.Code")]
    [InlineData("WinGet", "SingleName", "https://winget.run/pkg/SingleName")]
    [InlineData("npm", "@openai/codex", "https://www.npmjs.com/package/%40openai/codex")]
    [InlineData("npm", "@openai/codex/extra", null)]
    [InlineData("composer", "laravel/framework", "https://packagist.org/packages/laravel/framework")]
    [InlineData("pip", "requests", "https://pypi.org/project/requests/")]
    [InlineData("cargo", "ripgrep", "https://crates.io/crates/ripgrep")]
    [InlineData("dotnet-tool", "dotnet-ef", "https://www.nuget.org/packages/dotnet-ef")]
    [InlineData("powershellmodule", "PSReadLine", "https://www.powershellgallery.com/packages/PSReadLine")]
    [InlineData("vscode", "ms-dotnettools.csharp", "https://marketplace.visualstudio.com/items?itemName=ms-dotnettools.csharp")]
    [InlineData("homebrew", "git", "https://formulae.brew.sh/formula/git")]
    [InlineData("gem", "bundler", "https://rubygems.org/gems/bundler")]
    [InlineData("chocolatey", "../evil", null)]
    [InlineData("chocolatey", "-flag", null)]
    [InlineData("unknown", "foo", null)]
    [InlineData("", "foo", null)]
    [InlineData("winget", null, null)]
    public void VersionStabilityFilter_BuildPackageInfoUrl_ValidatesAndEncodesSafely(
        string? source,
        string? packageId,
        string? expectedLink)
    {
        Assert.Equal(expectedLink, VersionStabilityFilter.BuildPackageInfoUrl(source, packageId));
        Assert.Null(VersionStabilityFilter.BuildPackageInfoUrl("npm", new string('a', 161)));
    }

    [Fact]
    public void CliCommandParser_ValidatesFlagsRejectsNumericEnumAndDefaultsHeadlessDryRunToConservative()
    {
        Assert.Equal(CliMode.Gui, CliCommandParser.Parse([]).Mode);

        var help = CliCommandParser.Parse(["--headless-update", "--help"]);
        Assert.Equal(CliMode.Help, help.Mode);
        Assert.Null(help.ParseError);

        var headlessUpdate = CliCommandParser.Parse(["--headless-update"]);
        Assert.Equal(CliMode.Update, headlessUpdate.Mode);
        Assert.True(headlessUpdate.Yes);
        Assert.True(headlessUpdate.Online);
        Assert.Equal(MaintenanceProfile.Conservative, headlessUpdate.Profile);

        var dryHeadless = CliCommandParser.Parse(["--headless-update", "--dry-run"]);
        Assert.True(dryHeadless.DryRun);
        Assert.False(dryHeadless.Yes);
        Assert.Equal(MaintenanceProfile.Conservative, dryHeadless.Profile);
        Assert.Null(dryHeadless.ParseError);

        var explicitDryHeadless = CliCommandParser.Parse(["--headless-update", "--dry-run", "--profile", "BleedingEdge"]);
        Assert.Equal(MaintenanceProfile.BleedingEdge, explicitDryHeadless.Profile);
        Assert.Null(explicitDryHeadless.ParseError);

        var onlyParsed = CliCommandParser.Parse(["update", "--only", "winget, npm", "--cleanup", "--notify"]);
        Assert.Equal(CliMode.Update, onlyParsed.Mode);
        Assert.True(onlyParsed.Cleanup);
        Assert.True(onlyParsed.Notify);
        Assert.Equal(["winget", "npm"], onlyParsed.OnlySources);
        Assert.Null(onlyParsed.ParseError);

        Assert.NotNull(CliCommandParser.Parse(["--profile"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["--profile", "999"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["--profile", "--yes"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["--only"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["--only", "-v"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["--unknown-flag"]).ParseError);
        Assert.NotNull(CliCommandParser.Parse(["stray"]).ParseError);
    }

    [Fact]
    public void OfflineLicenseService_RejectsEmptyKeyAndDefaultsHolderName()
    {
        var dbPath = Path.Combine(_tempDir, "lic.db");
        var db = new LocalGuardDb(dbPath);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pubSpki = ecdsa.ExportSubjectPublicKeyInfo();
        var svc = new OfflineLicenseService(db, pubSpki);

        Assert.False(svc.ValidateKey(null).IsValid);
        Assert.False(svc.ValidateKey("   ").IsValid);
        Assert.False(svc.ValidateKey("LG1.abc").IsValid);

        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            licenseId = "LIC-001",
            holderName = "",
            tier = LicenseTier.Pro,
            issuedUtc = DateTimeOffset.UtcNow
        });
        var sig = ecdsa.SignData(payload, HashAlgorithmName.SHA256);
        var key = $"LG1.{Base64Url(payload)}.{Base64Url(sig)}";

        var result = svc.ValidateKey(key);
        Assert.True(result.IsValid);
        Assert.Equal(LicenseTier.Pro, result.Tier);
        Assert.Equal("Pro", result.HolderName);
    }

    [Fact]
    public void LocalGuardDb_SkipsCorruptSnapshotsAndEnforcesCaseInsensitivePins()
    {
        var dbPath = Path.Combine(_tempDir, "corrupt.db");
        var db = new LocalGuardDb(dbPath);
        db.SaveSnapshot(new DeviceScanSnapshot
        {
            Id = "good-snap",
            TimestampUtc = DateTimeOffset.UtcNow,
            OverallStatus = HealthStatus.Healthy
        });

        using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO scan_snapshots (id, timestamp_utc, overall_status, app_count, finding_count, duration_ms, payload_json)
                VALUES ('bad-snap', '2026-12-17T00:00:00Z', 0, 0, 0, 0, '{corrupt json');
                """;
            cmd.ExecuteNonQuery();
        }

        var loaded = db.GetRecentSnapshots(10);
        Assert.Single(loaded);
        Assert.Equal("good-snap", loaded[0].Id);

        db.PinPackage(new PinnedPackageRecord { Source = "WinGet", PackageId = "Git.Git", PinnedVersion = "2.48.0", Reason = "stability" });
        db.PinPackage(new PinnedPackageRecord { Source = "winget", PackageId = "git.git", PinnedVersion = "2.49.0", Reason = "updated" });
        var pins = db.GetPinnedPackages();
        Assert.Single(pins);
        Assert.Equal("2.49.0", pins[0].PinnedVersion);

        db.SetSetting("profile.default", "NotARealProfile");
        Assert.Equal(MaintenanceProfile.Balanced, db.GetMaintenanceProfile());
    }

    [Fact]
    public void PrivilegedProbeApplier_MatchesTwoPhysicalDisksOneToOneWithoutOverwriting()
    {
        var snapshot = new DeviceScanSnapshot
        {
            HardwareInfo = new HardwareInfo
            {
                Disks =
                [
                    new DiskHealthInfo { Name = "Example NVMe SSD (Disk 0)", IsPhysicalDisk = true },
                    new DiskHealthInfo { Name = "Example NVMe SSD (Disk 1)", IsPhysicalDisk = true }
                ]
            }
        };

        const string probeJson = """
            LOCALGUARD_PRIV_PROBE_JSON:{"Disks":[{"FriendlyName":"Example NVMe SSD","Wear":5,"Temperature":38},{"FriendlyName":"Example NVMe SSD","Wear":42,"Temperature":51}]}
            """;

        Assert.True(PrivilegedProbeApplier.TryApplyJson(snapshot, probeJson));
        Assert.Equal(5, snapshot.HardwareInfo.Disks[0].WearPercent);
        Assert.Equal(38, snapshot.HardwareInfo.Disks[0].TemperatureCelsius);
        Assert.Equal(42, snapshot.HardwareInfo.Disks[1].WearPercent);
        Assert.Equal(51, snapshot.HardwareInfo.Disks[1].TemperatureCelsius);
    }

    [Fact]
    public void UpdatePlanner_NormalizesSubSourcesDeduplicatesRespectsOverlapsAndHandlesLargeMajorBumps()
    {
        var snapshot = new DeviceScanSnapshot
        {
            SoftwareInventory = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication { Name = "Git", PackageId = "Git.Git", Source = "WinGet:User", CanonicalId = "git" },
                    new InstalledApplication { Name = "Git", PackageId = "git", Source = "Chocolatey", CanonicalId = "git" }
                ],
                Overlaps =
                [
                    new SoftwareOverlap
                    {
                        CanonicalId = "git",
                        DisplayName = "Git",
                        Installations =
                        [
                            new InstalledApplication { Name = "Git", PackageId = "Git.Git", Source = "WinGet:User", CanonicalId = "git" },
                            new InstalledApplication { Name = "Git", PackageId = "git", Source = "Chocolatey", CanonicalId = "git" }
                        ]
                    }
                ]
            },
            SecurityPosture = new SecurityPosture
            {
                AdvisoryMatches =
                [
                    new VulnerabilityAdvisoryMatch { ProductName = "CustomTool", AdvisoryId = "CVE-2026-0001", Severity = FindingSeverity.High }
                ]
            },
            Updates = new UpdateSummary
            {
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "PowerShell", Id = "Microsoft.PowerShell", Source = "WinGet:Machine", CurrentVersion = "7.4.0", AvailableVersion = "7.5.0" },
                    new PendingUpdateItem { Name = "PowerShell Dup", Id = "Microsoft.PowerShell", Source = "WinGet:User", CurrentVersion = "7.4.0", AvailableVersion = "7.5.0" },
                    new PendingUpdateItem { Name = "Git Choco", Id = "git", Source = "Chocolatey", CurrentVersion = "2.47.0", AvailableVersion = "2.48.0" },
                    new PendingUpdateItem { Name = "HugeVer", Id = "foo.bar", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "99999999999.0.0" },
                    new PendingUpdateItem { Name = "CustomTool", Id = "custom.tool", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "2.0.0" },
                    new PendingUpdateItem { Name = "LockedApp", Id = "locked.app", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", IsBlockedByRunningProcess = true, BlockingReason = "Process busy" },
                    new PendingUpdateItem { Name = "PinnedApp", Id = "pinned.app", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "1.2.0" },
                    new PendingUpdateItem { Name = "SkippedApp", Id = "skipped.app", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "1.3.0" },
                    new PendingUpdateItem { Name = "ExcludedApp", Id = "excluded.app", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "1.4.0" },
                    new PendingUpdateItem { Name = "BetaApp", Id = "beta.app", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "2.0.0-beta.1", IsPreRelease = true },
                    new PendingUpdateItem { Name = "TruncApp", Id = "trunc.app…", Source = "WinGet", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", IsTruncated = true }
                ]
            }
        };

        var pins = new[] { new PinnedPackageRecord { Source = "WinGet", PackageId = "pinned.app", PinnedVersion = "1.0.0" } };
        var skips = new[] { new SkippedVersionRecord { Source = "WinGet", PackageId = "skipped.app", SkippedVersion = "1.3.0" } };

        // Conservative: major jump sets RequiresReview=true, Chocolatey git suppressed by WinGet overlap, PowerShell deduped, pins/skips/locks/exclusions/prerelease/truncation respected
        var conservative = UpdatePlanner.BuildPlan(
            snapshot,
            MaintenanceProfile.Conservative,
            excludedPackageIds: ["excluded.app"],
            pinnedPackages: pins,
            skippedVersions: skips,
            onlySources: ["winget", "chocolatey", "npm"]);

        var hugeItem = conservative.Items.Single(i => i.Update.Id == "foo.bar");
        Assert.Equal(PlanItemDisposition.WillUpdate, hugeItem.Disposition);
        Assert.True(hugeItem.RequiresReview);
        Assert.Single(conservative.Items, i => i.Update.Id == "Microsoft.PowerShell");
        var gitChoco = conservative.Items.Single(i => i.Update.Id == "git");
        Assert.Equal(PlanItemDisposition.SkippedOverlap, gitChoco.Disposition);
        Assert.Contains("owned by preferred manager WinGet", gitChoco.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(PlanItemDisposition.DeferredByLock, conservative.Items.Single(i => i.Update.Id == "locked.app").Disposition);
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, conservative.Items.Single(i => i.Update.Id == "pinned.app").Disposition);
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, conservative.Items.Single(i => i.Update.Id == "skipped.app").Disposition);
        Assert.Equal(PlanItemDisposition.ExcludedByUser, conservative.Items.Single(i => i.Update.Id == "excluded.app").Disposition);
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, conservative.Items.Single(i => i.Update.Id == "beta.app").Disposition);
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, conservative.Items.Single(i => i.Update.Id == "trunc.app…").Disposition);

        var secFirst = UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.SecurityFirst);
        var customPlan = secFirst.Items.Single(i => i.Update.Id == "custom.tool");
        Assert.Equal(PlanItemDisposition.WillUpdate, customPlan.Disposition);
        Assert.Contains("SecurityFirst", customPlan.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(PlanItemDisposition.SkippedByPolicy, secFirst.Items.Single(i => i.Update.Id == "foo.bar").Disposition);

        var reproducible = UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.Reproducible);
        Assert.All(reproducible.Items, i => Assert.NotEqual(PlanItemDisposition.WillUpdate, i.Disposition));

        var bleeding = UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.BleedingEdge);
        Assert.Equal(PlanItemDisposition.WillUpdate, bleeding.Items.Single(i => i.Update.Id == "beta.app").Disposition);
        Assert.Equal(PlanItemDisposition.WillUpdate, UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.Developer).Items.Single(i => i.Update.Id == "foo.bar").Disposition);
        Assert.Equal(PlanItemDisposition.WillUpdate, UpdatePlanner.BuildPlan(snapshot, MaintenanceProfile.AiPowerUser).Items.Single(i => i.Update.Id == "foo.bar").Disposition);
    }

    [Fact]
    public void LocalAdvisoryService_EnforcesWordBoundariesPreReleaseComparisonAndOsvEcosystemMatch()
    {
        Assert.True(LocalAdvisoryService.TryCompareLooseVersions("2.5.0-rc1", "2.5.0", out var cmp));
        Assert.True(cmp < 0);

        var cachePath = Path.Combine(_tempDir, "advisories", "cisa-kev.json");
        var svc = new LocalAdvisoryService(cachePath);

        // Write OSV entry for npm "lodash" AND corrupt local nvd-github-cache.json to confirm resilient logging
        File.WriteAllText(svc.OsvCacheFilePath, JsonSerializer.Serialize(new[]
        {
            new { advisoryId = "GHSA-test-1", ecosystem = "npm", packageName = "lodash", installedVersion = "4.17.20", summary = "Test" }
        }));
        File.WriteAllText(svc.LocalRuleCacheFilePath, "{bad json");

        var inv = new SoftwareInventory
        {
            Applications =
            [
                new InstalledApplication { Name = "GitHub CLI", PackageId = "GitHub.cli", Version = "2.0.0", Source = "WinGet" },
                new InstalledApplication { Name = "jQuery", PackageId = "jquery", Version = "1.5.0", Source = "Chocolatey" },
                // Same name "lodash" under Chocolatey should NOT match npm OSV entry
                new InstalledApplication { Name = "lodash", PackageId = "lodash", Version = "4.17.20", Source = "Chocolatey" },
                // Actual npm lodash SHOULD match
                new InstalledApplication { Name = "lodash", PackageId = "lodash", Version = "4.17.20", Source = "npm" }
            ]
        };

        var (matches, _) = svc.EvaluateAdvisories(inv, new OsInfo { Platform = "Windows", LifecycleStatus = OsLifecycleStatus.Supported });
        Assert.DoesNotContain(matches, m => m.ProductName.Equals("GitHub CLI", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(matches, m => m.ProductName.Equals("jQuery", StringComparison.OrdinalIgnoreCase));
        Assert.Single(matches, m => m.AdvisoryId == "GHSA-test-1");
    }

    [Fact]
    public void OsLifecycleEvaluator_EvaluatesMacOsDateDrivenWindows11HighBuildAndLtsc()
    {
        var mac14Early = new OsInfo { Platform = "macOS", Version = "14.6" };
        OsLifecycleEvaluator.Evaluate(mac14Early, new DateOnly(2026, 1, 1));
        Assert.Equal(OsLifecycleStatus.Supported, mac14Early.LifecycleStatus);

        var mac14Near = new OsInfo { Platform = "macOS", Version = "14.6" };
        OsLifecycleEvaluator.Evaluate(mac14Near, new DateOnly(2026, 8, 1));
        Assert.Equal(OsLifecycleStatus.ApproachingEol, mac14Near.LifecycleStatus);

        var mac14Eol = new OsInfo { Platform = "macOS", Version = "14.6" };
        OsLifecycleEvaluator.Evaluate(mac14Eol, new DateOnly(2026, 10, 1));
        Assert.Equal(OsLifecycleStatus.EndOfLife, mac14Eol.LifecycleStatus);

        var win11Future = new OsInfo { Platform = "Windows", Build = "27100" };
        OsLifecycleEvaluator.Evaluate(win11Future);
        Assert.Equal(OsLifecycleStatus.Supported, win11Future.LifecycleStatus);

        var win10Ltsc = new OsInfo { Platform = "Windows", Edition = "Windows 10 IoT Enterprise LTSC", Build = "19044" };
        OsLifecycleEvaluator.Evaluate(win10Ltsc);
        Assert.Equal(OsLifecycleStatus.ApproachingEol, win10Ltsc.LifecycleStatus);

        var win10Consumer = new OsInfo { Platform = "Windows", Edition = "Windows 10 Pro", Build = "19045" };
        OsLifecycleEvaluator.Evaluate(win10Consumer);
        Assert.Equal(OsLifecycleStatus.EndOfLife, win10Consumer.LifecycleStatus);
    }

    [Fact]
    public void WorkstationManifestService_BlocksUnsafeIdsAndPreventsDoubleMatching()
    {
        Assert.False(WorkstationManifestService.IsSafePackageIdForAutoInstall("-evil"));
        Assert.False(WorkstationManifestService.IsSafePackageIdForAutoInstall("foo/../bar"));
        Assert.False(WorkstationManifestService.IsSafePackageIdForAutoInstall(@"foo\bar"));
        Assert.True(WorkstationManifestService.IsSafePackageIdForAutoInstall("@openai/codex"));

        var baseline = new WorkstationManifest
        {
            Schema = "localguard.manifest.v1",
            Packages =
            [
                new ManifestPackageEntry { Source = "npm", Id = "pkgA", Name = "pkgA", Version = "1.0.0" },
                new ManifestPackageEntry { Source = "npm", Id = "pkgA", Name = "pkgA", Version = "1.0.0" }
            ]
        };

        var current = new SoftwareInventory
        {
            Applications =
            [
                new InstalledApplication { Source = "npm", PackageId = "pkgA", Name = "pkgA", Version = "1.0.0" }
            ]
        };

        var drift = WorkstationManifestService.Compare(baseline, current);
        Assert.Equal(1, drift.MatchingCount);
        Assert.Single(drift.MissingPackages);
    }

    [Fact]
    public void ReportExporter_NeutralizesCsvFormulasWritesBinaryPdfHeaderWrapsLinesAndBuildsZip()
    {
        var snap = new DeviceScanSnapshot
        {
            MachineName = "HOST-1",
            SoftwareInventory = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication
                    {
                        Name = "=cmd|' /C calc'!A0",
                        Publisher = "=SUM(A1,B1)",
                        PackageId = "Bearer secret1234567890",
                        Version = "1.0",
                        Source = "WinGet"
                    }
                ]
            },
            Findings =
            [
                new DiagnosticFinding
                {
                    RuleId = "r1",
                    Category = "Test",
                    Severity = FindingSeverity.Low,
                    Title = new string('X', 150),
                    PlainSummary = "Summary",
                    Recommendation = "Fix"
                }
            ]
        };

        var csv = ReportExporter.ExportCsvInventory(snap);
        Assert.Contains("'=cmd|' /C calc'!A0,", csv, StringComparison.Ordinal);
        Assert.Contains("\"'=SUM(A1,B1)\"", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("secret1234567890", csv, StringComparison.Ordinal);

        var pdf = ReportExporter.ExportPdfBytes(snap, []);
        var pdfText = Encoding.Latin1.GetString(pdf);
        Assert.StartsWith("%PDF-1.4\n%", pdfText, StringComparison.Ordinal);
        Assert.Equal(0xE2, pdf[10]);

        var html = ReportExporter.ExportHtml(
            snap,
            [],
            trends: new TrendReport { Summary = "Stable", Indicators = [new TrendIndicator { Metric = "Disk", Direction = "Stable", Status = HealthStatus.Healthy, Detail = "OK" }] });
        Assert.Contains("Content-Security-Policy", html, StringComparison.Ordinal);
        Assert.Contains("Historical Trends", html, StringComparison.Ordinal);

        var zipPath = Path.Combine(_tempDir, "bundle.zip");
        var testLogger = new RotatingFileLogger(Path.Combine(_tempDir, "logs"));
        testLogger.Info("Test", "Bearer supersecret_token_xyz");
        ReportExporter.ExportSupportBundleZip(zipPath, snap, [], logger: testLogger);
        Assert.True(File.Exists(zipPath));

        using var zip = ZipFile.OpenRead(zipPath);
        var logEntry = zip.GetEntry("application.jsonl");
        Assert.NotNull(logEntry);
        using var reader = new StreamReader(logEntry!.Open());
        var logText = reader.ReadToEnd();
        Assert.DoesNotContain("supersecret_token_xyz", logText, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", logText, StringComparison.Ordinal);
    }

    [Fact]
    public void GraphIdentityDiffTrendsAndRuleEngine_FixCrossCuttingEdgeCases()
    {
        var snap = new DeviceScanSnapshot
        {
            OsInfo = new OsInfo { Platform = "Linux", Edition = "Ubuntu", Version = "24.04" },
            HardwareInfo = new HardwareInfo
            {
                Disks =
                [
                    new DiskHealthInfo { Name = "/dev/nvme0n1", IsPhysicalDisk = true, ReadErrorsUncorrected = 2, Status = HealthStatus.Healthy },
                    new DiskHealthInfo { Name = "/dev/sda", IsPhysicalDisk = true, TemperatureCelsius = 68, Status = HealthStatus.Healthy },
                    new DiskHealthInfo { Name = "DataVol", IsPhysicalDisk = false, IsLogicalVolume = true, TotalSizeGb = 2000, FreeSpaceGb = 150 }
                ],
                Gpus =
                [
                    new GpuInfo { Name = "AMD RX 7800 XT", DriverVersion = "1.0", DriverDate = "2020-01-01" }
                ],
                RecentCrashes =
                [
                    new ReliabilityEvent { TimestampUtc = DateTimeOffset.UtcNow, ProductName = "app", Summary = "1" },
                    new ReliabilityEvent { TimestampUtc = DateTimeOffset.UtcNow, ProductName = "app", Summary = "2" },
                    new ReliabilityEvent { TimestampUtc = DateTimeOffset.UtcNow, ProductName = "app", Summary = "3" }
                ]
            },
            SoftwareInventory = new SoftwareInventory
            {
                Applications =
                [
                    new InstalledApplication { Name = "python-tool", PackageId = "python-tool", Source = "Chocolatey", Version = "1.0" },
                    new InstalledApplication { Name = ".NET SDK", PackageId = "dotnet-sdk", Source = "WinGet", Version = "10.0.100" }
                ],
                AiWorkspace = new AiWorkspaceInfo
                {
                    DetectedTools =
                    [
                        new AiToolInfo { Name = "Claude Code", Command = "claude", Version = "1.0" },
                        new AiToolInfo { Name = "OpenCode", Command = "opencode", Version = "1.0" }
                    ],
                    McpServers =
                    [
                        new McpServerInfo { Name = "fs", SourceConfig = "OpenCode config", Command = "npx" }
                    ]
                }
            },
            Updates = new UpdateSummary
            {
                PendingUpdates =
                [
                    new PendingUpdateItem { Name = "Claude Code", Id = "@anthropic-ai/claude-code", Source = "npm", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", IsBlockedByRunningProcess = true },
                    new PendingUpdateItem { Name = "Codex", Id = "@openai/codex", Source = "npm", CurrentVersion = "1.0.0", AvailableVersion = "1.1.0", IsBlockedByRunningProcess = true }
                ]
            },
            Diagnostics = new DiagnosticsReport
            {
                RunningLockProcesses =
                [
                    new RunningLockProcess { ProcessName = "claude", ProcessId = 42, ImpactNote = "active" }
                ]
            }
        };

        _ = SoftwareIdentityResolver.DetectOverlaps(snap.SoftwareInventory.Applications);
        Assert.Null(snap.SoftwareInventory.Applications[0].CanonicalId);
        Assert.Equal("dotnet-sdk", snap.SoftwareInventory.Applications[1].CanonicalId);

        var graph = WorkstationKnowledgeGraphService.Build(snap);
        Assert.Contains(graph.Edges, e => e.SourceNodeId == "ai:opencode" && e.TargetNodeId == "cfg:opencode config" && e.Relation == "CONFIGURED_BY");
        Assert.DoesNotContain(graph.Edges, e => e.SourceNodeId == "ai:claude" && e.TargetNodeId == "cfg:opencode config");
        Assert.Contains(graph.Edges, e => e.SourceNodeId == "pkg:npm:@anthropic-ai/claude-code" && e.Relation == "LOCKED_BY");
        Assert.DoesNotContain(graph.Edges, e => e.SourceNodeId == "pkg:npm:@openai/codex" && e.Relation == "LOCKED_BY");

        var (_, findings) = DiagnosticRuleEngine.Evaluate(snap);
        Assert.Contains(findings, f => f.RuleId.StartsWith("hardware.disk.critical.", StringComparison.Ordinal) && f.Severity == FindingSeverity.Critical);
        Assert.Contains(findings, f => f.RuleId.StartsWith("hardware.disk.wear.", StringComparison.Ordinal) && f.Severity == FindingSeverity.Medium);
        Assert.Contains(findings, f => f.RuleId.StartsWith("hardware.disk.low-space.", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.RuleId.StartsWith("hardware.gpu.aging-driver.", StringComparison.Ordinal));
        var crashFinding = findings.Single(f => f.RuleId == "hardware.reliability.crashes");
        Assert.Null(crashFinding.SuggestedBrokerAction);

        // TrendAnalysisService orders unsorted snapshots and tracks 0.0 GB full drives
        var older = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow.AddDays(-2),
            HardwareInfo = new HardwareInfo
            {
                Disks = [new DiskHealthInfo { Name = "C:", IsPhysicalDisk = false, IsLogicalVolume = true, TotalSizeGb = 100, FreeSpaceGb = 25 }]
            }
        };
        var newer = new DeviceScanSnapshot
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            HardwareInfo = new HardwareInfo
            {
                Disks = [new DiskHealthInfo { Name = "C:", IsPhysicalDisk = false, IsLogicalVolume = true, TotalSizeGb = 100, FreeSpaceGb = 0 }]
            }
        };
        var trends = TrendAnalysisService.Analyze([older, newer]);
        Assert.Contains(trends.Indicators, i => i.Metric.Contains("Free space (C:)", StringComparison.Ordinal) && i.Status == HealthStatus.AttentionRequired && i.Detail.Contains("-25.0 GB", StringComparison.Ordinal));

        // SnapshotDiffService keeps distinct FindingKey and normalizes 'v' version prefix
        var diff = SnapshotDiffService.Compare(
            new DeviceScanSnapshot
            {
                SoftwareInventory = new SoftwareInventory
                {
                    Applications = [new InstalledApplication { Name = "A", PackageId = "A", Source = "npm", Version = "v1.0.0" }]
                },
                Findings = [new DiagnosticFinding { RuleId = "r1", Title = "Old" }]
            },
            new DeviceScanSnapshot
            {
                SoftwareInventory = new SoftwareInventory
                {
                    Applications = [new InstalledApplication { Name = "A", PackageId = "A", Source = "npm", Version = "1.0.0" }]
                },
                Findings = [new DiagnosticFinding { RuleId = "r1", Title = "New" }]
            });
        Assert.Empty(diff.UpdatedApplications);
        Assert.Single(diff.NewFindings);
    }

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
