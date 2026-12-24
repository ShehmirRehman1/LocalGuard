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
            win.Icon = Logo();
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
                Icon = Logo(),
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

    private static WindowIcon Logo()
    {
        using var file = Avalonia.Platform.AssetLoader.Open(new Uri($"avares://{typeof(App).Assembly.GetName().Name}/Assets/LocalGuard.ico"));
        return new WindowIcon(file);
    }
}
#pragma warning restore MA0049
