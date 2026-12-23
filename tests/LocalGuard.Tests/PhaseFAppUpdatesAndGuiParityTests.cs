using System.Net;
using System.Security.Cryptography;
using System.Text;
using LocalGuard.App.ViewModels;
using LocalGuard.Broker;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class PhaseFAppUpdatesAndGuiParityTests
{
    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    [Fact]
    public void AppVersionInfo_ReadsSingleSourcedVersion070()
    {
        Assert.Equal("0.7.0", AppVersionInfo.CurrentVersion);
    }

    [Theory]
    [InlineData("0.6.0", "0.7.0", true)]
    [InlineData("0.7.0", "0.7.1", true)]
    [InlineData("0.7.0", "v1.0.0", true)]
    [InlineData("0.7.0", "0.7.0", false)]
    [InlineData("0.7.1", "0.7.0", false)]
    [InlineData("1.0.0", "0.9.9", false)]
    [InlineData("0.7.0", "0.8.0-beta.1", true)]
    public void AppUpdateService_IsNewerVersion_ComparesSemVerCleanly(string current, string candidate, bool expected)
    {
        Assert.Equal(expected, AppUpdateService.IsNewerVersion(current, candidate));
    }

    [Theory]
    [InlineData("https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.7.1/LocalGuard-Setup-0.7.1-win-x64.exe", true)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset/12345", true)]
    [InlineData("https://release-assets.githubusercontent.com/abc/installer.exe", true)]
    [InlineData("http://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.7.1/LocalGuard-Setup-0.7.1-win-x64.exe", false)]
    [InlineData("https://github.com/OtherUser/OtherRepo/releases/download/v1.0.0/evil.exe", false)]
    [InlineData("https://evil.example.com/LocalGuard-Setup-0.7.1-win-x64.exe", false)]
    [InlineData("https://github.com/ShehmirRehman1/LocalGuard/releases/download/../evil.exe", false)]
    public void AppUpdateService_IsAllowedReleaseAssetUri_EnforcesStrictAllowlist(string candidateAddress, bool expected)
    {
        var ok = Uri.TryCreate(candidateAddress, UriKind.Absolute, out var uri);
        Assert.Equal(expected, ok && AppUpdateService.IsAllowedReleaseAssetUri(uri));
    }

    [Fact]
    public async Task AppUpdateService_CheckForUpdateAsync_FindsNewerRelease_AndIgnoresDraftsAndUntrustedAssets()
    {
        const string json = """
            [
              {
                "tag_name": "v9.9.9",
                "name": "Draft Release",
                "draft": true,
                "prerelease": false,
                "body": "Should be ignored"
              },
              {
                "tag_name": "v0.8.0",
                "name": "LocalGuard v0.8.0",
                "draft": false,
                "prerelease": true,
                "html_url": "https://github.com/ShehmirRehman1/LocalGuard/releases/tag/v0.8.0",
                "body": "## LocalGuard v0.8.0\nAdded faster scans and clearer safety cards.",
                "assets": [
                  {
                    "name": "LocalGuard-Setup-0.8.0-win-x64.exe",
                    "browser_download_url": "https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.8.0/LocalGuard-Setup-0.8.0-win-x64.exe"
                  },
                  {
                    "name": "checksums.txt",
                    "browser_download_url": "https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.8.0/checksums.txt"
                  }
                ]
              }
            ]
            """;

        using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        });
        using var svc = new AppUpdateService(httpHandler: handler, currentVersionOverride: "0.7.0");

        var result = await svc.CheckForUpdateAsync();
        Assert.True(result.IsUpdateAvailable);
        Assert.Equal("0.8.0", result.LatestVersion);
        Assert.Equal("LocalGuard-Setup-0.8.0-win-x64.exe", result.InstallerFileName);
        Assert.NotNull(result.InstallerDownloadUrl);
        Assert.NotNull(result.ChecksumsDownloadUrl);
        Assert.Contains("faster scans", result.ReleaseNotesSummary, StringComparison.OrdinalIgnoreCase);

        // When prereleases are excluded, beta release is ignored
        var stableOnly = await svc.CheckForUpdateAsync(includePrereleases: false);
        Assert.False(stableOnly.IsUpdateAvailable);
    }

    [Fact]
    public async Task AppUpdateService_DownloadAndVerifyInstallerAsync_VerifiesSha256_AndDeletesOnMismatch()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-upd-{Guid.NewGuid():N}");
        try
        {
            var payload = Encoding.UTF8.GetBytes("synthetic-installer-bytes-v0.8.0");
            var goodHash = Convert.ToHexStringLower(SHA256.HashData(payload));
            var badHash = new string('a', 64);

            var release = new AppUpdateCheckResult
            {
                IsUpdateAvailable = true,
                CurrentVersion = "0.7.0",
                LatestVersion = "0.8.0",
                InstallerFileName = "LocalGuard-Setup-0.8.0-win-x64.exe",
                InstallerDownloadUrl = "https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.8.0/LocalGuard-Setup-0.8.0-win-x64.exe",
                ChecksumsDownloadUrl = "https://github.com/ShehmirRehman1/LocalGuard/releases/download/v0.8.0/checksums.txt"
            };

            // 1. Valid SHA-256 succeeds
            using (var goodHandler = new StubHttpMessageHandler(req =>
            {
                if (req.RequestUri!.AbsolutePath.EndsWith("checksums.txt", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent($"{goodHash}  LocalGuard-Setup-0.8.0-win-x64.exe\n", Encoding.UTF8, "text/plain")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(payload)
                };
            }))
            using (var svc = new AppUpdateService(httpHandler: goodHandler, currentVersionOverride: "0.7.0"))
            {
                var ok = await svc.DownloadAndVerifyInstallerAsync(release, tempDir);
                Assert.True(ok.Succeeded);
                Assert.NotNull(ok.VerifiedFilePath);
                Assert.True(File.Exists(ok.VerifiedFilePath));
                Assert.Equal(goodHash, ok.ActualSha256);

                // Verify ShellLauncher accepts the verified file inside tempDir and rejects traversal
                Assert.True(ShellLauncher.TryValidateVerifiedInstallerPath(ok.VerifiedFilePath, tempDir, out _, out _));
                Assert.False(ShellLauncher.TryValidateVerifiedInstallerPath(Path.Combine(tempDir, "..", "LocalGuard-Setup-0.8.0-win-x64.exe"), tempDir, out _, out _));
                Assert.False(ShellLauncher.TryValidateVerifiedInstallerPath(Path.Combine(tempDir, "evil.bat"), tempDir, out _, out _));
            }

            // 2. Mismatched SHA-256 fails closed and deletes .part file
            var mismatchDir = Path.Combine(tempDir, "mismatch");
            using (var badHandler = new StubHttpMessageHandler(req =>
            {
                if (req.RequestUri!.AbsolutePath.EndsWith("checksums.txt", StringComparison.OrdinalIgnoreCase))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent($"{badHash}  LocalGuard-Setup-0.8.0-win-x64.exe\n", Encoding.UTF8, "text/plain")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(payload)
                };
            }))
            using (var svc = new AppUpdateService(httpHandler: badHandler, currentVersionOverride: "0.7.0"))
            {
                var bad = await svc.DownloadAndVerifyInstallerAsync(release, mismatchDir);
                Assert.False(bad.Succeeded);
                Assert.Contains("SHA-256", bad.ErrorMessage, StringComparison.OrdinalIgnoreCase);
                Assert.Empty(Directory.GetFiles(mismatchDir));
            }

            // 3. Missing checksums.txt entry fails closed
            var missingDir = Path.Combine(tempDir, "missing");
            using (var missingHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{goodHash}  some-other-file.zip\n", Encoding.UTF8, "text/plain")
            }))
            using (var svc = new AppUpdateService(httpHandler: missingHandler, currentVersionOverride: "0.7.0"))
            {
                var missing = await svc.DownloadAndVerifyInstallerAsync(release, missingDir);
                Assert.False(missing.Succeeded);
                Assert.Empty(Directory.GetFiles(missingDir));
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void BrokerExecutor_ScheduleSpec_SupportsGuiFlags_AndRejectsInvalidOrInjectedOptions()
    {
        const string exe = @"C:\Program Files\LocalGuard\LocalGuard.App.exe";

        // Backwards compatible defaults
        var defaultScanArgs = BrokerSchedule.BuildScheduleTaskArgs(exe, "DAILY@09:30", unattendedUpdate: false);
        Assert.Contains("--headless-scan --online --notify", string.Join(' ', defaultScanArgs), StringComparison.Ordinal);

        // Explicit offline silent scan
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ScheduleScanTask,
            TargetId = "WEEKLY:MON@08:00|OFFLINE,SILENT"
        }).IsValid);
        var offlineScanArgs = BrokerSchedule.BuildScheduleTaskArgs(exe, "WEEKLY:MON@08:00|OFFLINE,SILENT", unattendedUpdate: false);
        var offlineTr = offlineScanArgs[Array.IndexOf(offlineScanArgs, "/TR") + 1];
        Assert.DoesNotContain("--online", offlineTr, StringComparison.Ordinal);
        Assert.DoesNotContain("--notify", offlineTr, StringComparison.Ordinal);

        // Auto-update with cleanup, notify & --only manager filter
        Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest
        {
            Action = BrokerActionId.ScheduleUnattendedUpdateTask,
            TargetId = "WEEKLY:SUN@03:30|NOTIFY,CLEANUP,ONLY:WinGet+npm"
        }).IsValid);
        var updateArgs = BrokerSchedule.BuildScheduleTaskArgs(exe, "WEEKLY:SUN@03:30|NOTIFY,CLEANUP,ONLY:WinGet+npm", unattendedUpdate: true);
        var updateTr = updateArgs[Array.IndexOf(updateArgs, "/TR") + 1];
        Assert.Contains("--headless-update", updateTr, StringComparison.Ordinal);
        Assert.Contains("--only WinGet,npm", updateTr, StringComparison.Ordinal);
        Assert.Contains("--cleanup", updateTr, StringComparison.Ordinal);
        Assert.Contains("--notify", updateTr, StringComparison.Ordinal);

        // Fail-closed rejections
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = "DAILY@09:00|CLEANUP" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleUnattendedUpdateTask, TargetId = "DAILY@09:00|ONLINE" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleUnattendedUpdateTask, TargetId = "DAILY@09:00|ONLY:WinGet;calc" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleUnattendedUpdateTask, TargetId = "DAILY@09:00|ONLY:../evil" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = "DAILY@09:00|UNKNOWN" }).IsValid);
        Assert.False(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = "DAILY@09:00|" }).IsValid);
    }

    [Fact]
    public void RecoveryViewModel_BuildScheduleSpec_EmitsValidBrokerSpecs()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"lg-rec-{Guid.NewGuid():N}.db");
        try
        {
            var db = new LocalGuardDb(dbPath);
            db.Initialize();
            var bundle = PlatformServiceFactory.CreateProviderBundle(db);
            var orchestrator = new DeviceScanOrchestrator(
                bundle.OsHardware, bundle.Security, bundle.Software,
                bundle.Updates, bundle.Diagnostics, bundle.Recovery,
                new LocalGuard.Core.Advisories.LocalAdvisoryService(), db);
            var pipeline = new ChronologicalPipelineEngine(orchestrator, bundle.Broker, bundle.Registry, db);
            var vm = new RecoveryViewModel(
                db, pipeline, new LocalNotificationService(),
                (_, _, _) => Task.CompletedTask,
                new SetupInstaller((_, _, _) => Task.FromResult(new BrokerBatchResult()), (_, _, _, _) => Task.FromResult(new ProcessRunResult(false, -1, "", "", false)), () => { }),
                _ => Task.FromResult(false),
                (_, _, _, _) => Task.FromResult(false),
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                () => { },
                registry: bundle.Registry)
            {
                SelectedScheduleFrequency = "DAILY",
                ScheduleTimeText = "07:45",
                ScheduleScanOnline = false,
                ScheduleNotifyOnFindings = false,
                ScheduleAutoUpdateCleanup = true
            };

            var scanSpec = vm.BuildScheduleSpec(unattendedUpdate: false);
            Assert.Equal("DAILY@07:45|OFFLINE,SILENT", scanSpec);
            Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleScanTask, TargetId = scanSpec }).IsValid);

            var updateSpec = vm.BuildScheduleSpec(unattendedUpdate: true);
            Assert.Equal("DAILY@07:45|SILENT,CLEANUP", updateSpec);
            Assert.True(BrokerRequestRules.ValidateRequest(new BrokerRequest { Action = BrokerActionId.ScheduleUnattendedUpdateTask, TargetId = updateSpec }).IsValid);
        }
        finally
        {
            if (File.Exists(dbPath)) File.Delete(dbPath);
        }
    }
}
