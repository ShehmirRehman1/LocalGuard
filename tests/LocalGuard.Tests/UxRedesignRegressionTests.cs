using System.Globalization;
using LocalGuard.App.Converters;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Abstractions;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Storage;
using LocalGuard.Platform;
using LocalGuard.Platform.Adapters;
using LocalGuard.Platform.Universal;
using Xunit;

namespace LocalGuard.Tests;

public sealed class UxRedesignRegressionTests
{
    [Fact]
    public void PreScanState_IsHonestOnOverviewAndUpdates()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ux-prescan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();
        try
        {
            var overview = new OverviewViewModel(
                (_, _, _) => Task.CompletedTask,
                () => Task.CompletedTask);

            Assert.False(overview.HasScanned);
            Assert.Equal("—", overview.HealthRingText);
            Assert.Equal("Scan This PC", overview.PrimaryActionLabel);

            var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
            var exec = new MaintenanceExecutionService(new NoOpBrokerClient(), registry, db);
            using var updates = new UpdatesViewModel(
                exec,
                db,
                (_, _, _) => Task.FromResult(true),
                (_, _, _, _) => Task.FromResult(true),
                () => [],
                _ => { },
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                _ => { });

            Assert.False(updates.CanApplyUpdates);
            Assert.True(updates.ShowOfflineBanner);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void BrokerErrorTranslator_ClassifiesTruthfullyAndStripsRawProcessPaths()
    {
        Assert.Equal(ToastSeverity.Success, BrokerErrorTranslator.ClassifyStatusMessage("5 succeeded, 0 failed"));
        Assert.Equal(ToastSeverity.Success, BrokerErrorTranslator.ClassifyStatusMessage("Cleanup complete · 0 errors"));
        Assert.Equal(ToastSeverity.Warning, BrokerErrorTranslator.ClassifyStatusMessage("AttentionRequired · 2 checks need review"));
        Assert.Equal(ToastSeverity.Error, BrokerErrorTranslator.ClassifyStatusMessage("Action did not complete: helper denied"));
        Assert.Equal(ToastSeverity.Error, BrokerErrorTranslator.ClassifyStatusMessage("1 succeeded, 2 failed"));

        var rawError = "An error occurred trying to start process 'C:\\Users\\alice\\App\\LocalGuard.Broker.exe' with working directory 'C:\\foo'. Access denied.";
        var friendly = BrokerErrorTranslator.ToUserMessage(BrokerActionId.DismCheckHealth, rawError);
        Assert.DoesNotContain(".exe", friendly, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("C:\\Users", friendly, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Administrator helper", friendly, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CacheFootprintRowViewModel_UpdatesSelectedTotalsLiveOnToggle()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ux-cache-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();
        try
        {
            var cleaner = new SafeCacheCleaner(db);
            var pathRepair = new PathRepairService(db);
            var diag = new DiagnosticsViewModel(
                cleaner,
                pathRepair,
                db,
                (_, _, _) => Task.CompletedTask,
                (_, _, _, _) => Task.FromResult(true),
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                () => { });

            diag.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                Diagnostics = new DiagnosticsReport
                {
                    CacheFootprints =
                    [
                        new CacheFootprintItem
                        {
                            CategoryId = "npm-cache",
                            Category = "npm Cache",
                            Path = "C:\\cache\\npm",
                            SizeMb = 400,
                            IsSafeCache = true,
                            IsSelectedForCleanup = true
                        },
                        new CacheFootprintItem
                        {
                            CategoryId = "pip-cache",
                            Category = "pip Cache",
                            Path = "C:\\cache\\pip",
                            SizeMb = 250,
                            IsSafeCache = true,
                            IsSelectedForCleanup = true
                        },
                        new CacheFootprintItem
                        {
                            CategoryId = "empty-cache",
                            Category = "Empty Cache",
                            Path = "C:\\cache\\empty",
                            SizeMb = 0,
                            IsSafeCache = true,
                            IsSelectedForCleanup = false
                        }
                    ]
                }
            });

            Assert.Equal(2, diag.NonEmptyCacheRows.Count);
            Assert.Single(diag.EmptyCacheRows);
            Assert.Contains("650", diag.SelectedCacheCleanupSummaryText, StringComparison.Ordinal);

            diag.NonEmptyCacheRows[0].IsSelectedForCleanup = false;
            Assert.Contains("250", diag.SelectedCacheCleanupSummaryText, StringComparison.Ordinal);

            diag.NonEmptyCacheRows[1].IsSelectedForCleanup = false;
            Assert.False(diag.CanCleanCaches);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void UpdatesViewModel_SelectiveCheckboxesExcludeUncheckedAndPinSyncsAcrossTabs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ux-upd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();
        try
        {
            var registry = new PackageAdapterRegistry([], NullLocalGuardLogger.Instance);
            var exec = new MaintenanceExecutionService(new NoOpBrokerClient(), registry, db);
            var pinnedChangedCount = 0;

            var apps = new ApplicationsViewModel(
                registry,
                (_, _, _) => Task.CompletedTask,
                exec,
                db,
                (_, _, _, _) => Task.FromResult(true),
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                () => { });

            using var updates = new UpdatesViewModel(
                exec,
                db,
                (_, _, _) => Task.FromResult(true),
                (_, _, _, _) => Task.FromResult(true),
                () => [],
                _ => { },
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                _ => { },
                onPinnedChanged: () =>
                {
                    pinnedChangedCount++;
                    apps.ReloadPinnedPackages();
                });

            var itemA = new PendingUpdateItem
            {
                Name = "Tool A",
                Id = "tool.a",
                CurrentVersion = "1.0.0",
                AvailableVersion = "1.1.0",
                Source = "winget"
            };
            var itemB = new PendingUpdateItem
            {
                Name = "Tool B",
                Id = "tool.b",
                CurrentVersion = "2.0.0",
                AvailableVersion = "2.1.0",
                Source = "winget"
            };

            updates.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                Updates = new UpdateSummary
                {
                    OnlineChecksPerformed = true,
                    PendingUpdates = [itemA, itemB]
                }
            });

            Assert.Equal(2, updates.SelectedApprovedCount);
            Assert.Equal("Update Selected (2)", updates.ApprovedActionLabel);
            Assert.True(updates.CanApplyUpdates);

            updates.FilteredPlanRows[0].IsSelected = false;
            Assert.Equal(1, updates.SelectedApprovedCount);
            Assert.Equal("Update Selected (1)", updates.ApprovedActionLabel);

            updates.PinFromPlanCommand.Execute(itemB);
            Assert.Equal(1, pinnedChangedCount);
            Assert.Single(apps.PinnedPackages);
            Assert.Equal("tool.b", apps.PinnedPackages[0].PackageId);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task OverviewViewModel_DeepLinkActionRoutingNavigatesToTargetSectionAndSubView()
    {
        string? navSection = null;
        string? navSubView = null;

        var overview = new OverviewViewModel(
            (_, _, _) => Task.CompletedTask,
            () => Task.CompletedTask,
            navigate: s => navSection = s,
            onNavigateSubView: (s, sub) =>
            {
                navSection = s;
                navSubView = sub;
            });

        var overlapFinding = new DiagnosticFinding
        {
            RuleId = "overlap.duplicate",
            Category = "Software Overlap",
            Title = "Duplicate Python installation",
            Recommendation = "Keep newest installation and remove duplicates."
        };
        overview.SelectFindingCommand.Execute(overlapFinding);
        Assert.Equal("Applications", overview.SelectedFindingTargetSection);
        Assert.Equal("Overlaps", overview.SelectedFindingTargetSubView);
        Assert.True(overview.SelectedFindingHasAction);
        await overview.RunFindingActionCommand.ExecuteAsync(overlapFinding);
        Assert.Equal("Applications", navSection);
        Assert.Equal("Overlaps", navSubView);

        var pathFinding = new DiagnosticFinding
        {
            Category = "PATH",
            Title = "Duplicate PATH entries detected",
            Recommendation = "Clean User PATH duplicates."
        };
        overview.SelectFindingCommand.Execute(pathFinding);
        Assert.Equal("Diagnostics", overview.SelectedFindingTargetSection);
        Assert.Equal("Path", overview.SelectedFindingTargetSubView);
        await overview.RunFindingActionCommand.ExecuteAsync(pathFinding);
        Assert.Equal("Diagnostics", navSection);
        Assert.Equal("Path", navSubView);
    }

    [Fact]
    public void SecurityViewModel_SearchFiltersAcrossAllFourSubTabs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ux-sec-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();
        try
        {
            var advisories = new LocalAdvisoryService(Path.Combine(tempDir, "advisories.json"));
            var vm = new SecurityViewModel(
                advisories,
                db,
                (_, _, _) => Task.CompletedTask,
                () => true,
                () => { },
                _ => { },
                () => { });

            vm.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                SecurityPosture = new SecurityPosture
                {
                    Checks =
                    [
                        new SecurityCheckResult { Title = "Windows Defender Firewall", Status = HealthStatus.Healthy },
                        new SecurityCheckResult { Title = "BitLocker Drive Encryption", Status = HealthStatus.Healthy }
                    ],
                    AdvisoryMatches =
                    [
                        new VulnerabilityAdvisoryMatch { ProductName = "OpenSSL", AdvisoryId = "CVE-2025-0001" },
                        new VulnerabilityAdvisoryMatch { ProductName = "Node.js", AdvisoryId = "CVE-2025-0002" }
                    ],
                    AsrRules =
                    [
                        new AsrRuleStatus { RuleName = "Block Office macro execution", Mode = "Enabled" },
                        new AsrRuleStatus { RuleName = "Block credential stealing", Mode = "Audit" }
                    ],
                    StartupEntries =
                    [
                        new StartupEntry { Name = "OneDrive", Command = "OneDrive.exe" },
                        new StartupEntry { Name = "Spotify", Command = "Spotify.exe" }
                    ],
                    ThirdPartyServices =
                    [
                        new ServiceSecurityEntry { DisplayName = "Tailscale Service", ServiceName = "Tailscale" },
                        new ServiceSecurityEntry { DisplayName = "Docker Engine", ServiceName = "com.docker.service" }
                    ],
                    ScheduledTasks =
                    [
                        new ScheduledTaskEntry { TaskName = "GoogleUpdateTask" },
                        new ScheduledTaskEntry { TaskName = "LocalGuardDailyScan" }
                    ],
                    NetworkListeners =
                    [
                        new NetworkListenerEntry { ProcessName = "node", Port = 3000 },
                        new NetworkListenerEntry { ProcessName = "postgres", Port = 5432 }
                    ]
                }
            });

            vm.SecuritySearchQuery = "Firewall";
            Assert.Single(vm.FilteredSecurityChecks);

            vm.SecuritySearchQuery = "OpenSSL";
            Assert.Single(vm.FilteredAdvisoryMatches);

            vm.SecuritySearchQuery = "macro";
            Assert.Single(vm.FilteredAsrRules);

            vm.SecuritySearchQuery = "Docker";
            Assert.Single(vm.FilteredThirdPartyServices);
            Assert.Empty(vm.FilteredStartupEntries);

            vm.SecuritySearchQuery = "5432";
            Assert.Single(vm.FilteredNetworkListeners);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task DiagnosticsViewModel_ConsolidatedCleanupExecutesSingleBatch()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lg-ux-batch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var db = new LocalGuardDb(Path.Combine(tempDir, "localguard.db"));
        db.Initialize();
        try
        {
            var batchCalls = 0;
            BrokerBatchRequest? captured = null;
            var cleaner = new SafeCacheCleaner(db);
            var pathRepair = new PathRepairService(db);

            var diag = new DiagnosticsViewModel(
                cleaner,
                pathRepair,
                db,
                (_, _, _) => Task.CompletedTask,
                (_, _, _, _) => Task.FromResult(true),
                () => true,
                () => { },
                () => Task.CompletedTask,
                _ => { },
                () => { },
                executeBrokerBatch: (req, _) =>
                {
                    batchCalls++;
                    captured = req;
                    return Task.FromResult(new BrokerBatchResult
                    {
                        Succeeded = true,
                        CompletedCount = req.Steps.Count,
                        FailedCount = 0
                    });
                },
                onConfirmSpec: _ => Task.FromResult(true));

            diag.UpdateFromSnapshot(new DeviceScanSnapshot
            {
                Diagnostics = new DiagnosticsReport
                {
                    CacheFootprints =
                    [
                        new CacheFootprintItem
                        {
                            CategoryId = "npm-cache",
                            Category = "npm Cache",
                            Path = Path.Combine(tempDir, "nonexistent-npm"),
                            SizeMb = 120,
                            IsSafeCache = true,
                            IsSelectedForCleanup = true
                        }
                    ]
                }
            });

            diag.IncludeSystemCleanup = true;
            await diag.CleanSafeCachesAsync();

            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(1, batchCalls);
                Assert.NotNull(captured);
                Assert.True(captured!.Steps.Count >= 1);
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void FormattingConverters_ReturnConsumerFriendlyStrings()
    {
        var utc = new DateTimeOffset(2026, 6, 15, 18, 30, 0, TimeSpan.Zero);
        var formattedDate = (string)UtcToLocalDisplayConverter.Instance.Convert(utc, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.DoesNotContain("2026-06-15T18:30", formattedDate, StringComparison.Ordinal);
        Assert.DoesNotContain("UTC", formattedDate, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Jun 15", formattedDate, StringComparison.Ordinal);

        Assert.Equal("<1s", DurationMsToHumanConverter.Instance.Convert(850L, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("2.4s", DurationMsToHumanConverter.Instance.Convert(2400L, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("1m 15s", DurationMsToHumanConverter.Instance.Convert(75000L, typeof(string), null, CultureInfo.InvariantCulture));

        Assert.Equal("450 MB", MbToHumanSizeConverter.Instance.Convert(450.0, typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("1.5 GB", MbToHumanSizeConverter.Instance.Convert(1536.0, typeof(string), null, CultureInfo.InvariantCulture));

        Assert.Equal("WinGet", SourceIdToDisplayNameConverter.Instance.Convert("winget", typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("Chocolatey", SourceIdToDisplayNameConverter.Instance.Convert("choco", typeof(string), null, CultureInfo.InvariantCulture));
        Assert.Equal("npm", SourceIdToDisplayNameConverter.Instance.Convert("npm", typeof(string), null, CultureInfo.InvariantCulture));

        var capped = (string)FileCountCappedConverter.Instance.Convert(5000, typeof(string), null, CultureInfo.InvariantCulture);
        Assert.Contains("+", capped, StringComparison.Ordinal);
    }

    private sealed class NoOpBrokerClient : IBrokerClient
    {
        public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken = default) =>
            Task.FromResult(new BrokerResult { Succeeded = true });

        public Task<BrokerBatchResult> ExecuteBatchAsync(
            BrokerBatchRequest request,
            Action<BrokerStreamEvent>? onEvent = null,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new BrokerBatchResult { Succeeded = true });
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }
}
