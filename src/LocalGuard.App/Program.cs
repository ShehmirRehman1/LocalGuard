using Avalonia;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            LogFatal(e.ExceptionObject?.ToString() ?? "Unknown fatal exception");
        };

        var cli = CliCommandParser.Parse(args);
        if (!string.IsNullOrWhiteSpace(cli.ParseError))
        {
            Console.Error.WriteLine($"Error: {cli.ParseError}");
            Console.Error.WriteLine("Run 'LocalGuard.App.exe --help' to inspect valid options.");
            return 2;
        }
        if (cli.Mode == CliMode.Help)
        {
            PrintUsage();
            return 0;
        }
        if (cli.Mode == CliMode.HeadlessScan)
        {
            return RunHeadlessScanAsync(cli.Online, cli.Notify).GetAwaiter().GetResult();
        }
        if (cli.Mode == CliMode.Update)
        {
            return RunCliUpdateAsync(cli).GetAwaiter().GetResult();
        }

        using var guiLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.GuiSingleInstanceLockName, TimeSpan.Zero);
        if (guiLock is null)
        {
            Console.Error.WriteLine("LocalGuard is already running.");
            return 0;
        }

        try
        {
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
            return 0;
        }
        catch (Exception ex)
        {
            LogFatal(ex.ToString());
            throw;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine($"""
            LocalGuard v{AppVersionInfo.CurrentVersion} — 100% Local Device Freshness, Maintenance & Security

            Usage:
              LocalGuard.App.exe                          Launch desktop GUI
              LocalGuard.App.exe update [options]         Run 7-stage update pipeline (defaults to --dry-run unless --yes)
              LocalGuard.App.exe --headless-update [opts] Non-interactive conservative update pipeline
              LocalGuard.App.exe --headless-scan [opts]   Run device health & security scan cleanly

            Options:
              --dry-run             Preview planned updates without making system changes
              --yes, -y             Approve execution of planned updates
              --profile <Name>      Balanced | Conservative | BleedingEdge | Developer | AiPowerUser | SecurityFirst | Reproducible
              --only <src1,src2>    Restrict update execution to specific ecosystems (e.g. WinGet,npm,pip)
              --cleanup             Clean safe package caches after updates finish
              --online              Enable online package update checks during --headless-scan
              --notify              Dispatch local OS alert when findings or pending updates exist
              --help, -h            Show this help message
            """);
    }

    internal static int EvaluateCliUpdateExitCode(PipelineRunResult res)
    {
        ArgumentNullException.ThrowIfNull(res);
        if (res.Cancelled) return 130;
        if (!res.SafetyGuardPassed ||
            res.OverallStatus == HealthStatus.Critical ||
            res.Stages.Any(s => s.Status == PipelineStageStatus.Failed))
        {
            return 1;
        }
        return 0;
    }

    private static async Task<int> RunCliUpdateAsync(CliInvocation cli)
    {
        var logger = new RotatingFileLogger();
        using var maintLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.MaintenanceExecutionLockName, TimeSpan.FromSeconds(5));
        if (maintLock is null)
        {
            logger.Warn("CliUpdate", "Aborted CLI update because another LocalGuard maintenance operation holds the execution lock.");
            await Console.Error.WriteLineAsync("Another LocalGuard maintenance operation is already running.").ConfigureAwait(false);
            return 3;
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += cancelHandler;

        try
        {
            var db = new LocalGuardDb();
            db.Initialize();
            var advisories = new LocalAdvisoryService();
            var bundle = PlatformServiceFactory.CreateProviderBundle(db, logger);
            var orchestrator = new DeviceScanOrchestrator(
                bundle.OsHardware, bundle.Security, bundle.Software,
                bundle.Updates, bundle.Diagnostics, bundle.Recovery,
                advisories, db, logger);
            var pipeline = new ChronologicalPipelineEngine(orchestrator, bundle.Broker, bundle.Registry, db, logger);

            Console.WriteLine($"LocalGuard CLI update starting (Profile={cli.Profile}, DryRun={cli.DryRun}, Only={(cli.OnlySources.Count == 0 ? "All" : string.Join(",", cli.OnlySources))})...");
            var res = await pipeline.RunAsync(new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = cli.DryRun,
                Profile = cli.Profile,
                ExcludedPackageIds = db.GetExcludedPackageIds(),
                OnlySources = cli.OnlySources,
                CreateRestorePointBeforeChanges = !cli.DryRun
            },
            onLog: entry => Console.WriteLine($"[{entry.Stage}][{entry.Level}] {entry.Message}"),
            cancellationToken: cts.Token).ConfigureAwait(false);

            if (cli.Cleanup && !cli.DryRun && !cts.IsCancellationRequested)
            {
                var cleaner = new SafeCacheCleaner(db, logger);
                var safeIds = res.PreScanSnapshot.Diagnostics.CacheFootprints
                    .Where(c => c.IsSafeCache && c.IsSelectedForCleanup && !string.IsNullOrWhiteSpace(c.CategoryId))
                    .Select(c => c.CategoryId)
                    .ToList();
                var (_, _, cleanMsg) = await cleaner.CleanSelectedCachesAsync(safeIds, cts.Token).ConfigureAwait(false);
                Console.WriteLine($"[Cleanup] {cleanMsg}");
            }

            var finalSnapshot = res.PostScanSnapshot ?? res.PreScanSnapshot;
            if (cli.Notify && !cts.IsCancellationRequested)
            {
                var (shouldNotify, title, body) = LocalNotificationService.BuildNotificationSummary(finalSnapshot);
                if (shouldNotify)
                {
                    var notifier = new LocalNotificationService(logger);
                    await notifier.SendNotificationAsync(title, body).ConfigureAwait(false);
                }
            }

            Console.WriteLine($"LocalGuard CLI update finished: Cancelled={res.Cancelled}, SafetyPassed={res.SafetyGuardPassed}, Approved={res.Plan.ApprovedCount}, Verified={res.VerificationItems.Count(v => v.VersionVerified)}/{res.VerificationItems.Count}, Status={res.OverallStatus}");
            return EvaluateCliUpdateExitCode(res);
        }
        catch (OperationCanceledException)
        {
            await Console.Error.WriteLineAsync("LocalGuard CLI update cancelled by user.").ConfigureAwait(false);
            return 130;
        }
        catch (Exception ex)
        {
            logger.Error("CliUpdate", "CLI update failed", ex);
            await Console.Error.WriteLineAsync($"LocalGuard CLI update failed: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    private static async Task<int> RunHeadlessScanAsync(bool includeOnline, bool notifyOnIssues)
    {
        var logger = new RotatingFileLogger();
        using var maintLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.MaintenanceExecutionLockName, TimeSpan.FromSeconds(5));
        if (maintLock is null)
        {
            logger.Warn("HeadlessScan", "Aborted headless scan because another LocalGuard maintenance operation holds the execution lock.");
            await Console.Error.WriteLineAsync("Another LocalGuard maintenance operation is already running.").ConfigureAwait(false);
            return 3;
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += cancelHandler;

        try
        {
            var db = new LocalGuardDb();
            db.Initialize();
            var advisories = new LocalAdvisoryService();
            var (osHw, sec, soft, upd, diag, rec, _, _) = PlatformServiceFactory.CreateProviders(db, logger);
            var orchestrator = new DeviceScanOrchestrator(osHw, sec, soft, upd, diag, rec, advisories, db, logger);

            var (snapshot, diff) = await orchestrator.RunScanAsync(includeOnline, cancellationToken: cts.Token).ConfigureAwait(false);
            var reportsDir = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "reports");
            Directory.CreateDirectory(reportsDir);

            var stamp = DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss");
            var htmlPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.html");
            var jsonPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.json");
            var txtPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.txt");
            var pdfPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.pdf");

            var auditEvents = db.GetRecentAuditEvents(50);
            await File.WriteAllTextAsync(htmlPath, ReportExporter.ExportHtml(snapshot, auditEvents, diff), cts.Token).ConfigureAwait(false);
            await File.WriteAllTextAsync(jsonPath, ReportExporter.ExportJson(snapshot), cts.Token).ConfigureAwait(false);
            await File.WriteAllTextAsync(txtPath, ReportExporter.ExportPlainText(snapshot, auditEvents, diff, snapshot.TrendReport), cts.Token).ConfigureAwait(false);
            await File.WriteAllBytesAsync(pdfPath, ReportExporter.ExportPdfBytes(snapshot, auditEvents, diff, snapshot.TrendReport), cts.Token).ConfigureAwait(false);

            if (notifyOnIssues)
            {
                var (shouldNotify, title, body) = LocalNotificationService.BuildNotificationSummary(snapshot);
                if (shouldNotify)
                {
                    var notifier = new LocalNotificationService(logger);
                    var (_, notifSummary) = await notifier.SendNotificationAsync(title, body).ConfigureAwait(false);
                    db.AppendAudit(new AuditRecord
                    {
                        Source = "HeadlessNotify",
                        Action = "LocalNotification",
                        Target = snapshot.MachineName,
                        Reason = "Scheduled headless scan detected actionable items",
                        Result = notifSummary,
                        Details = $"{title} — {body}"
                    });
                }
            }

            Console.WriteLine($"LocalGuard headless scan complete: Duration={snapshot.DurationMs}ms, Status={snapshot.OverallStatus}, Findings={snapshot.Findings.Count}, Apps={snapshot.SoftwareInventory.Applications.Count}, PendingUpdates={snapshot.Updates.PendingUpdates.Count}, GraphNodes={snapshot.KnowledgeGraph.Nodes.Count}, GraphEdges={snapshot.KnowledgeGraph.Edges.Count}, Report={htmlPath}, Pdf={pdfPath}");
            return 0;
        }
        catch (OperationCanceledException)
        {
            await Console.Error.WriteLineAsync("LocalGuard headless scan cancelled by user.").ConfigureAwait(false);
            return 130;
        }
        catch (Exception ex)
        {
            logger.Error("HeadlessScan", "Headless scan failed", ex);
            LogFatal(ex.ToString());
            await Console.Error.WriteLineAsync($"LocalGuard headless scan failed: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();

    private static void LogFatal(string details)
    {
        try
        {
            var dir = LocalGuardDb.GetDefaultDataDirectory();
            Directory.CreateDirectory(dir);
            File.AppendAllText(
                Path.Combine(dir, "crash.log"),
                $"[{DateTimeOffset.UtcNow:O}] {details}{Environment.NewLine}");
        }
        catch (Exception ex)
        {
            // Crash logging must remain non-fatal if AppData is unwritable
            System.Diagnostics.Debug.WriteLine(ex.Message);
        }
    }
}
