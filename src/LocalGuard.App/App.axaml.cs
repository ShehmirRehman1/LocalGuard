using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using LocalGuard.App.ViewModels;
using LocalGuard.App.Views;
using LocalGuard.Core.Advisories;
using LocalGuard.Core.Licensing;
using LocalGuard.Core.Logging;
using LocalGuard.Core.Storage;
using LocalGuard.Core.Updates;
using LocalGuard.Platform;
using LocalGuard.Platform.Pipeline;
using LocalGuard.Platform.Makers;
using LocalGuard.Platform.Uninstall;
using LocalGuard.Platform.Universal;
using LocalGuard.Platform.Windows;
using Microsoft.Extensions.DependencyInjection;

namespace LocalGuard.App;

// Avalonia XAML application class conventionally shares its root namespace
#pragma warning disable MA0049
public partial class App : Application
{
    private ServiceProvider? _serviceProvider;
    private TrayIcon? _trayIcon;
    private DispatcherTimer? _backgroundTimer;
    private ShowRequest? _showRequests;


    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        var collection = new ServiceCollection();
        collection.AddSingleton<ILocalGuardLogger>(_ => RunContext.Log);
        collection.AddSingleton(_ =>
        {
            var db = new LocalGuardDb();
            db.Initialize();
            return db;
        });
        collection.AddSingleton<OfflineLicenseService>();
        collection.AddSingleton(sp =>
            new AppUpdateService(sp.GetRequiredService<ILocalGuardLogger>()));
        collection.AddSingleton(sp =>
            new LocalAdvisoryService(logger: sp.GetRequiredService<ILocalGuardLogger>()));
        collection.AddSingleton(sp => PlatformServiceFactory.CreateProviderBundle(
            sp.GetRequiredService<LocalGuardDb>(),
            sp.GetRequiredService<ILocalGuardLogger>()));
        collection.AddSingleton(sp => sp.GetRequiredService<PlatformProviderBundle>().Registry);
        collection.AddSingleton(sp => sp.GetRequiredService<PlatformProviderBundle>().Broker);
        collection.AddSingleton(s => new SafeCacheCleaner(s.GetRequiredService<LocalGuardDb>(), CachePlaces.FindForThisUser, s.GetRequiredService<ILocalGuardLogger>()));
        collection.AddSingleton<IUserPathStore, RegistryUserPathStore>();
        collection.AddSingleton<PathRepairService>();
        collection.AddSingleton<LocalNotificationService>();
        collection.AddSingleton<MaintenanceExecutionService>();
        if (OperatingSystem.IsWindows()) collection.AddSingleton<IRecycleBin, WindowsRecycleBin>().AddSingleton<RecycleBinCleaner>();
        if (OperatingSystem.IsWindows()) collection.AddSingleton<UninstallService>();
        if (OperatingSystem.IsWindows()) collection.AddSingleton<MakerUpdateService>();
        collection.AddSingleton(sp =>
        {
            var db = sp.GetRequiredService<LocalGuardDb>();
            var advisories = sp.GetRequiredService<LocalAdvisoryService>();
            var logger = sp.GetRequiredService<ILocalGuardLogger>();
            var bundle = sp.GetRequiredService<PlatformProviderBundle>();
            return new DeviceScanOrchestrator(
                bundle.OsHardware,
                bundle.Security,
                bundle.Software,
                bundle.Updates,
                bundle.Diagnostics,
                bundle.Recovery,
                advisories,
                db,
                logger,
                network: PlatformServiceFactory.CreateNetworkProvider(logger));
        });
        collection.AddSingleton<ChronologicalPipelineEngine>();
        collection.AddSingleton<MainViewModel>();
        collection.AddSingleton<MainWindow>();

        _serviceProvider = collection.BuildServiceProvider();

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var win = _serviceProvider.GetRequiredService<MainWindow>();
            var mainVm = _serviceProvider.GetRequiredService<MainViewModel>();
            var logger = _serviceProvider.GetRequiredService<ILocalGuardLogger>();
            win.DataContext = mainVm;
            mainVm.OwnUpdate.CloseForInstaller = () => desktop.Shutdown();
#if DEBUG
            if (string.Equals(Environment.GetEnvironmentVariable("LOCALGUARD_DEMO_SNAPSHOT"), "1", StringComparison.Ordinal))
            {
                mainVm.LoadSyntheticDemoSnapshot();
            }
#endif
            win.Icon = CreateEmbeddedShieldIcon();
            desktop.MainWindow = win;
            desktop.Exit += (_, _) => DisposeRuntimeResources();
            AttachTrayAndBackgroundTimer(desktop, win, mainVm, logger);
            if (LocalGuard.Core.Models.CliCommandParser.Parse(desktop.Args ?? []).IsAfterUpdate) Dispatcher.UIThread.Post(mainVm.ReportOwnUpdate, DispatcherPriority.Background);
            if (OperatingSystem.IsWindows()) _showRequests = ShowRequest.Listen(ShowRequest.Name, () => Dispatcher.UIThread.Post(() => ShowWindow(win)));
            Dispatcher.UIThread.UnhandledException += (_, e) =>
            {
                // One failed button must not end the program while something else is running
                logger.Error("App", "An action failed", e.Exception);
                mainVm.ReportFailedAction(e.Exception);
                e.Handled = true;
            };
        }

        base.OnFrameworkInitializationCompleted();
    }

    private void AttachTrayAndBackgroundTimer(
        IClassicDesktopStyleApplicationLifetime desktop,
        MainWindow win,
        MainViewModel vm,
        ILocalGuardLogger logger)
    {
        try
        {
            var openItem = new NativeMenuItem("Open LocalGuard");
            openItem.Click += (_, _) => ShowWindow(win);

            var scanItem = new NativeMenuItem("Look for updates and problems");
            scanItem.Click += async (_, _) =>
            {
                try
                {
                    await vm.RunBackgroundCheckAsync();
                }
                catch (Exception ex)
                {
                    logger.Error("Tray", "Tray online scan failed", ex);
                }
            };

            var exitItem = new NativeMenuItem("Quit LocalGuard");
            exitItem.Click += async (_, _) =>
            {
                if (await vm.MayQuitAsync()) desktop.Shutdown();
            };

            var trayMenu = new NativeMenu();
            trayMenu.Items.Add(openItem);
            trayMenu.Items.Add(scanItem);
            trayMenu.Items.Add(new NativeMenuItemSeparator());
            trayMenu.Items.Add(exitItem);

            var tray = new TrayIcon
            {
                ToolTipText = "LocalGuard",
                Icon = CreateEmbeddedShieldIcon(),
                Menu = trayMenu,
                IsVisible = true
            };
            tray.Clicked += (_, _) => ShowWindow(win);

            _trayIcon = tray;
            if (Current is not null)
            {
                TrayIcon.SetIcons(Current, [tray]);
            }

            // Looks often, because a PC may be on for less than an hour. The check itself runs only when it is due.
            var timer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(10) };
            timer.Tick += async (_, _) =>
            {
                try
                {
                    if (vm.IsBackgroundCheckDue(DateTimeOffset.UtcNow)) await vm.RunBackgroundCheckAsync();
                }
                catch (Exception ex)
                {
                    logger.Error("Tray", "Background scheduled scan failed", ex);
                }
            };
            _backgroundTimer = timer;
            timer.Start();
        }
        catch (Exception ex)
        {
            // Keep app startup safe if OS desktop tray daemon is absent
            logger.Warn("Tray", $"System tray initialization skipped: {ex.Message}");
        }
    }

    private static void ShowWindow(MainWindow win)
    {
        win.Show();
        if (win.WindowState == WindowState.Minimized) win.WindowState = WindowState.Normal;
        win.Activate();
    }

    private void DisposeRuntimeResources()
    {
        if (OperatingSystem.IsWindows()) _showRequests?.Dispose();
        _showRequests = null;
        if (_backgroundTimer is not null)
        {
            _backgroundTimer.Stop();
            _backgroundTimer = null;
        }

        if (_trayIcon is not null)
        {
            if (Current is not null)
            {
                TrayIcon.SetIcons(Current, []);
            }
            _trayIcon.Dispose();
            _trayIcon = null;
        }

        _serviceProvider?.Dispose();
        _serviceProvider = null;
    }

    internal static WindowIcon CreateEmbeddedShieldIcon()
    {
        // Crisp 32x32 32-bit BGRA rounded Apple Blue shield with white checkmark (zero external files)
        const int size = 32;
        const int xorBytes = size * size * 4;
        const int andBytes = size * 4;
        const int dibSize = 40 + xorBytes + andBytes;

        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms);

        bw.Write((ushort)0); // Reserved
        bw.Write((ushort)1); // ICO
        bw.Write((ushort)1); // Count

        bw.Write((byte)size);
        bw.Write((byte)size);
        bw.Write((byte)0);
        bw.Write((byte)0);
        bw.Write((ushort)1);
        bw.Write((ushort)32);
        bw.Write((uint)dibSize);
        bw.Write((uint)22);

        bw.Write((uint)40);
        bw.Write(size);
        bw.Write(size * 2);
        bw.Write((ushort)1);
        bw.Write((ushort)32);
        bw.Write((uint)0);
        bw.Write((uint)xorBytes);
        bw.Write(0);
        bw.Write(0);
        bw.Write((uint)0);
        bw.Write((uint)0);

        static double DistToSegment(double px, double py, double ax, double ay, double bx, double by)
        {
            var dx = bx - ax;
            var dy = by - ay;
            var t = Math.Clamp(((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy), 0, 1);
            var cx = ax + t * dx;
            var cy = ay + t * dy;
            return Math.Sqrt((px - cx) * (px - cx) + (py - cy) * (py - cy));
        }

        // Bottom-up BGRA scanlines
        for (var y = size - 1; y >= 0; y--)
        {
            for (var x = 0; x < size; x++)
            {
                var nx = (x - 15.5) / 11.5; // -1..1 across shield
                var ny = (y - 4.0) / 24.0;  // 0 top .. 1 bottom

                // Shield silhouette: slightly arched top, vertical sides, curved taper to bottom tip
                double halfWidth;
                if (ny < 0.0 || ny > 1.0)
                {
                    halfWidth = -1;
                }
                else if (ny < 0.14)
                {
                    halfWidth = ny / 0.14;
                    halfWidth = Math.Clamp(halfWidth * 0.25 + 0.75, 0, 1.0);
                }
                else if (ny < 0.48)
                {
                    halfWidth = 1.0;
                }
                else
                {
                    var t = (ny - 0.48) / 0.52;
                    halfWidth = Math.Max(0, 1.0 - t * t * 1.02);
                }

                var edgeDist = halfWidth < 0 ? -10 : (halfWidth - Math.Abs(nx)) * 11.5;
                var alpha = Math.Clamp(edgeDist + 0.6, 0, 1);
                if (alpha <= 0.01)
                {
                    bw.Write((uint)0);
                    continue;
                }

                // Subtle vertical Apple Blue gradient (#1E8EFF top -> #006CE0 bottom)
                var grad = Math.Clamp(ny, 0, 1);
                var r = (byte)(30 * (1 - grad) + 0 * grad);
                var g = (byte)(142 * (1 - grad) + 108 * grad);
                var b = (byte)(255 * (1 - grad) + 224 * grad);

                // Checkmark stroke
                var d1 = DistToSegment(x + 0.5, y + 0.5, 10.5, 16.5, 14.2, 20.4);
                var d2 = DistToSegment(x + 0.5, y + 0.5, 14.2, 20.4, 21.8, 12.2);
                var dCheck = Math.Min(d1, d2);
                var checkAlpha = Math.Clamp(1.65 - dCheck, 0, 1);

                var fr = (byte)(r * (1 - checkAlpha) + 255 * checkAlpha);
                var fg = (byte)(g * (1 - checkAlpha) + 255 * checkAlpha);
                var fb = (byte)(b * (1 - checkAlpha) + 255 * checkAlpha);
                var fa = (byte)Math.Round(alpha * 255);

                bw.Write(fb);
                bw.Write(fg);
                bw.Write(fr);
                bw.Write(fa);
            }
        }

        bw.Write(new byte[andBytes]);
        bw.Flush();
        ms.Position = 0;
        return new WindowIcon(ms);
    }
}
#pragma warning restore MA0049
