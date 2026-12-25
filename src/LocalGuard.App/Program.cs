using Avalonia;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Concurrency;
using LocalGuard.Core.Coverage;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Models;
using LocalGuard.Core.Planning;
using LocalGuard.Core.Reports;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Execution;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Universal;

namespace LocalGuard.App;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        var logger = new RotatingFileLogger();
        RunContext.UseDefaultLog(logger);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogFatal(e.ExceptionObject?.ToString() ?? "Unknown fatal exception");
        TaskScheduler.UnobservedTaskException += (_, e) => logger.Error("App", "Background work failed and nobody looked at the result", e.Exception);

        var cli = CliCommandParser.Parse(args);
        if (cli.Mode != CliMode.Gui) WriteEveryCharacter();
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

        logger.Log(new LogEvent(LogLevel.Info, "app.start", "App", $"LocalGuard {AppVersionInfo.CurrentVersion} started on {Environment.OSVersion.VersionString} ({cli.Mode})."));
        var exitCode = cli.Mode switch
        {
            CliMode.HeadlessScan => RunHeadlessScanAsync(cli, logger).GetAwaiter().GetResult(),
            CliMode.Update => RunCliUpdateAsync(cli, logger).GetAwaiter().GetResult(),
            _ => RunWindow(args)
        };
        logger.Log(new LogEvent(LogLevel.Info, "app.stop", "App", $"LocalGuard ended with code {exitCode}. Lost log lines: {logger.LostLines}."));
        return exitCode;
    }

    // The console of Windows starts with an old character set, which turns an arrow or a dash into "?"
    private static void WriteEveryCharacter()
    {
        try { Console.OutputEncoding = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false); }
        catch (IOException) { /* Quiet: there is no console, so nothing is written to one */ }
    }

    private static int RunWindow(string[] args)
    {
        using var guiLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.GuiSingleInstanceLockName, TimeSpan.Zero);
        if (guiLock is null)
        {
            var isShown = OperatingSystem.IsWindows() && ShowRequest.Send(ShowRequest.Name);
            Console.Error.WriteLine(isShown ? "LocalGuard is already running. Its window comes to the front." : "LocalGuard is already running.");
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
            LocalGuard v{AppVersionInfo.CurrentVersion} — keeps this PC updated and safe

            Usage:
              LocalGuard.App.exe                          Open the window
              LocalGuard.App.exe update [options]         Look for updates. Installs them only with --yes
              LocalGuard.App.exe --headless-update [opts] Update without questions, with the choices saved in Settings
              LocalGuard.App.exe --headless-scan [opts]   Scan this PC and save reports

            Options:
              --dry-run             Only show what would be updated
              --yes, -y             Install the updates
              --security-only       Install only security fixes in this run
              --previews            Also take preview versions in this run
              --only <src1,src2>    Only these sources, such as WinGet,npm,pip
              --cleanup             Free up space after the updates
              --online              Also look for updates during --headless-scan
              --scheduled           Run --headless-scan with the choices saved in LocalGuard, as the planned scan does
              --notify              Show a Windows message when something needs you
              --help, -h            Show this help
            """);
    }

    internal static int EvaluateCliUpdateExitCode(PipelineRunResult res)
    {
        ArgumentNullException.ThrowIfNull(res);
        if (res.Cancelled) return 130;
        if (!res.SafetyGuardPassed ||
            res.OverallStatus == HealthStatus.Critical ||
            res.SourcesWithoutAnswer.Count > 0 ||
            res.VerificationItems.Any(v => v.ExecutionOutcome == nameof(UpdateOutcome.Failed)) ||
            res.Stages.Any(s => s.Status == PipelineStageStatus.Failed))
        {
            return 1;
        }
        return 0;
    }

    private static async Task<int> RunCliUpdateAsync(CliInvocation cli, RotatingFileLogger logger)
    {
        using var maintLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.MaintenanceExecutionLockName, TimeSpan.FromSeconds(5));
        if (maintLock is null)
        {
            logger.Warn("CliUpdate", "Aborted CLI update because another LocalGuard maintenance operation holds the execution lock.");
            await Console.Error.WriteLineAsync("LocalGuard is already busy with something else. Try again later.").ConfigureAwait(false);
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
            var notify = cli.Notify || (cli.Unattended && db.GetTellAfterPlannedRuns());
            var cleanUp = cli.Cleanup || (cli.Unattended && db.GetCleanUpAfterUpdates());
            if (cli.Unattended && !cli.DryRun &&
                UnattendedRunGate.GetHoldReason(PowerAndNetworkReader.Read(logger), db.GetAllowScheduledUpdatesOnMetered()) is { } holdReason)
            {
                return await ReportHeldRunAsync(holdReason, notify, db, logger).ConfigureAwait(false);
            }

            var advisories = new LocalAdvisoryService(logger: logger);
            var bundle = PlatformServiceFactory.CreateProviderBundle(db, logger);
            var orchestrator = new DeviceScanOrchestrator(
                bundle.OsHardware, bundle.Security, bundle.Software,
                bundle.Updates, bundle.Diagnostics, bundle.Recovery,
                advisories, db, logger, network: PlatformServiceFactory.CreateNetworkProvider(logger));
            if (UpdatePlanner.UnknownSources(cli.OnlySources, bundle.Registry.GetSupportedAdapters().SelectMany(a => new[] { a.Id, a.DisplayName })) is { Count: > 0 } unknown)
            {
                await Console.Error.WriteLineAsync($"Error: '--only' does not know {string.Join(", ", unknown)}. It knows {string.Join(", ", bundle.Registry.GetSupportedAdapters().Select(a => a.Id))}.").ConfigureAwait(false);
                return 2;
            }

            var pipeline = new ChronologicalPipelineEngine(orchestrator, bundle.Broker, bundle.Registry, db, logger);

            var choices = cli.ChoicesOver(db.GetUpdateChoices());
            Console.WriteLine($"LocalGuard {(cli.DryRun ? "looks for updates. Nothing is installed" : "looks for updates and installs them")}. Chosen: {choices}. Sources: {(cli.OnlySources.Count == 0 ? "all" : string.Join(", ", cli.OnlySources))}.");
            var res = await pipeline.RunAsync(new PipelineOptions
            {
                IncludeOnlineChecks = true,
                DryRun = cli.DryRun,
                Choices = choices,
                ExcludedPackageIds = db.GetExcludedPackageIds(),
                OnlySources = cli.OnlySources,
                CreateRestorePointBeforeChanges = !cli.DryRun && db.GetRestorePointFirst(),
                Unattended = cli.Unattended
            },
            onLog: entry => Console.WriteLine($"[{entry.Stage}][{entry.Level}] {entry.Message}"),
            cancellationToken: cts.Token).ConfigureAwait(false);

            if (cleanUp && !cli.DryRun && !cts.IsCancellationRequested)
            {
                var cleaner = new SafeCacheCleaner(db, CachePlaces.FindForThisUser, logger);
                db.ApplyCleaningChoices(res.PreScanSnapshot.Diagnostics.CacheFootprints);
                var safeIds = res.PreScanSnapshot.Diagnostics.CacheFootprints
                    .Where(c => c.IsSafeCache && c.IsSelectedForCleanup && !string.IsNullOrWhiteSpace(c.CategoryId))
                    .Select(c => c.CategoryId)
                    .ToList();
                var cleaned = await cleaner.CleanSelectedCachesAsync(safeIds, cts.Token).ConfigureAwait(false);
                Console.WriteLine($"[Cleanup] {cleaned.Message}{Environment.NewLine}{cleaned.Details}");
            }

            var finalSnapshot = res.PostScanSnapshot ?? res.PreScanSnapshot;
            if (notify && !cts.IsCancellationRequested)
            {
                var (shouldNotify, title, body) = LocalNotificationService.BuildNotificationSummary(finalSnapshot, UpdatePlanner.ForThisPc(finalSnapshot, db));
                if (shouldNotify)
                {
                    var notifier = new LocalNotificationService(logger);
                    await notifier.SendNotificationAsync(title, body).ConfigureAwait(false);
                }
            }

            Console.WriteLine($"{(res.Cancelled ? "Stopped" : !res.SafetyGuardPassed ? "Not started" : "Finished")}. Planned: {res.Plan.ApprovedCount}. Installed and confirmed: {res.VerificationItems.Count(v => v.VersionVerified)} of {res.VerificationItems.Count}.");
            return EvaluateCliUpdateExitCode(res);
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("CliUpdate", "Stopped by the user");
            await Console.Error.WriteLineAsync("Stopped by you.").ConfigureAwait(false);
            return 130;
        }
        catch (Exception ex)
        {
            logger.Error("CliUpdate", "CLI update failed", ex);
            await Console.Error.WriteLineAsync($"The update run failed: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    private static async Task<int> ReportHeldRunAsync(string reason, bool notify, LocalGuardDb db, RotatingFileLogger logger)
    {
        Console.WriteLine(reason);
        logger.Info("CliUpdate", reason);
        db.AppendAudit(new AuditRecord
        {
            Source = "ScheduledUpdate",
            Action = "ScheduledUpdatePutOff",
            Target = "This PC",
            Reason = "Battery and metered-internet check before a scheduled run",
            Result = "PutOff",
            VerificationStatus = "NothingChanged",
            Details = reason
        });
        if (notify) await new LocalNotificationService(logger).SendNotificationAsync("LocalGuard updates put off", reason).ConfigureAwait(false);
        return 0;
    }

    private static async Task<int> RunHeadlessScanAsync(CliInvocation cli, RotatingFileLogger logger)
    {
        using var maintLock = LocalGuardProcessLocks.TryAcquire(LocalGuardProcessLocks.MaintenanceExecutionLockName, TimeSpan.FromSeconds(5));
        if (maintLock is null)
        {
            logger.Warn("HeadlessScan", "Aborted headless scan because another LocalGuard maintenance operation holds the execution lock.");
            await Console.Error.WriteLineAsync("LocalGuard is already busy with something else. Try again later.").ConfigureAwait(false);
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
            var advisories = new LocalAdvisoryService(logger: logger);
            var includeOnline = cli.Online || (cli.Scheduled && db.GetPlannedScansLookOnline());
            var notifyOnIssues = cli.Notify || (cli.Scheduled && db.GetTellAfterPlannedRuns());
            var (osHw, sec, soft, upd, diag, rec, _, _) = PlatformServiceFactory.CreateProviders(db, logger);
            var orchestrator = new DeviceScanOrchestrator(osHw, sec, soft, upd, diag, rec, advisories, db, logger, network: PlatformServiceFactory.CreateNetworkProvider(logger));

            var (snapshot, diff) = await orchestrator.RunScanAsync(includeOnline, cancellationToken: cts.Token).ConfigureAwait(false);
            var reportsDir = Path.Combine(LocalGuardDb.GetDefaultDataDirectory(), "reports");
            Directory.CreateDirectory(reportsDir);

            var stamp = DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss", System.Globalization.CultureInfo.InvariantCulture);
            var htmlPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.html");
            var jsonPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.json");
            var txtPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.txt");
            var pdfPath = Path.Combine(reportsDir, $"localguard-headless-{stamp}.pdf");

            var report = ReportData.Create(snapshot, db.GetRecentAuditEvents(int.MaxValue), diff, plan: UpdatePlanner.ForThisPc(snapshot, db));
            await File.WriteAllTextAsync(htmlPath, ReportExporter.ExportHtml(report), cts.Token).ConfigureAwait(false);
            await File.WriteAllTextAsync(jsonPath, ReportExporter.ExportJson(report), cts.Token).ConfigureAwait(false);
            await File.WriteAllTextAsync(txtPath, ReportExporter.ExportPlainText(report), cts.Token).ConfigureAwait(false);
            await File.WriteAllBytesAsync(pdfPath, ReportExporter.ExportPdfBytes(report), cts.Token).ConfigureAwait(false);

            if (notifyOnIssues)
            {
                var (shouldNotify, title, body) = LocalNotificationService.BuildNotificationSummary(snapshot, UpdatePlanner.ForThisPc(snapshot, db));
                if (shouldNotify)
                {
                    var notifier = new LocalNotificationService(logger);
                    var (_, notifSummary) = await notifier.SendNotificationAsync(title, body).ConfigureAwait(false);
                    db.AppendAudit(new AuditRecord
                    {
                        Source = "HeadlessNotify",
                        Action = "LocalNotification",
                        Target = snapshot.MachineName,
                        Reason = "The planned scan found something that needs you",
                        Result = notifSummary,
                        Details = $"{title} — {body}"
                    });
                }
            }

            Console.WriteLine(snapshot.Coverage.Headline);
            foreach (var gap in CoverageText.Gaps(snapshot.Coverage)) Console.WriteLine($"  Not fully checked: {gap}");
            Console.WriteLine($"LocalGuard headless scan complete: Duration={snapshot.DurationMs}ms, Status={snapshot.OverallStatus}, Findings={snapshot.Findings.Count}, Apps={snapshot.SoftwareInventory.Apps().Count}, PendingUpdates={snapshot.Updates.PendingUpdates.Count}, Report={htmlPath}, Pdf={pdfPath}");
            return 0;
        }
        catch (OperationCanceledException)
        {
            RunContext.Log.Info("HeadlessScan", "Stopped by the user");
            await Console.Error.WriteLineAsync("LocalGuard headless scan cancelled by user.").ConfigureAwait(false);
            return 130;
        }
        catch (Exception ex)
        {
            logger.Error("HeadlessScan", $"Headless scan failed: {ex}", ex);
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

    private static void LogFatal(string details) =>
        RunContext.Log.Log(new LogEvent(LogLevel.Error, "app.crash", "App", details));
}
