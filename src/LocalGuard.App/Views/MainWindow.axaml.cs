using LocalGuard.Core.Logging;
using System.ComponentModel;
using Avalonia.Controls;
using Avalonia.Controls.Notifications;
using Avalonia.Input;
using Avalonia.Threading;
using LocalGuard.App.ViewModels;
using LocalGuard.Core.Models;
using Ursa.Controls;

namespace LocalGuard.App.Views;

public partial class MainWindow : UrsaWindow
{
    private Ursa.Controls.WindowNotificationManager? _toastManager;
    private DispatcherTimer? _freshnessTimer;
    private DispatcherTimer? _elapsedTimer;
    private MainViewModel? _currentVm;
    private bool _toastArmed;

    public MainWindow()
    {
        InitializeComponent();
        WindowFit.Apply(this);
        InitializeToastManager();
        InitializeTimers();
        DataContextChanged += OnMainDataContextChanged;
        Closing += OnWindowClosing;
        Closed += OnWindowClosed;
        KeyDown += OnWindowKeyDown;
    }

    private void InitializeToastManager()
    {
        try
        {
            // BottomRight prevents toasts from ever covering page titles or sub-tab bars
            _toastManager = new Ursa.Controls.WindowNotificationManager(this)
            {
                MaxItems = 2,
                Position = NotificationPosition.BottomRight
            };
        }
        catch (Exception ex)
        {
            RunContext.Log.Warn("Window", "Messages in the corner of the window are not available", ex);
            _toastManager = null;
        }
    }

    private void InitializeTimers()
    {
        _freshnessTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(1) };
        _freshnessTimer.Tick += (_, _) => _currentVm?.RefreshFreshnessLabel();
        _freshnessTimer.Start();

        _elapsedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _elapsedTimer.Tick += (_, _) => _currentVm?.TickOperationClock();
        _elapsedTimer.Start();
    }

    private void OnMainDataContextChanged(object? sender, EventArgs e)
    {
        if (_currentVm is not null)
        {
            _currentVm.PropertyChanged -= OnViewModelPropertyChanged;
        }

        if (DataContext is MainViewModel vm)
        {
            _currentVm = vm;
            vm.ConfirmActionAsync = ShowConfirmActionAsync;
            vm.ConfirmActionSpecAsync = ShowConfirmActionSpecAsync;
            vm.ShowToast = ShowToastMessage;
            vm.ShowTypedToast = ShowTypedToastNotification;
            vm.PropertyChanged += OnViewModelPropertyChanged;
            _toastArmed = true;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        // Auto-focus Command Palette input whenever opened via click OR Ctrl+K
        if (e.PropertyName == nameof(MainViewModel.IsCommandPaletteOpen) &&
            _currentVm is { IsCommandPaletteOpen: true })
        {
            Dispatcher.UIThread.Post(() => CommandPaletteInput.Focus(), DispatcherPriority.Input);
        }
    }

    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not MainViewModel vm) return;

        if (e.Key == Key.K && (e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta)))
        {
            if (vm.IsCommandPaletteOpen)
            {
                vm.CloseCommandPaletteCommand.Execute(null);
            }
            else
            {
                vm.OpenCommandPaletteCommand.Execute(null);
            }
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && vm.IsCommandPaletteOpen)
        {
            vm.CloseCommandPaletteCommand.Execute(null);
            e.Handled = true;
        }
        else if ((e.Key == Key.F5 || (e.Key == Key.R && e.KeyModifiers.HasFlag(KeyModifiers.Control))) && !vm.IsScanning)
        {
            vm.RunQuickLocalScanCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnCommandPaletteInputKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not MainViewModel vm || vm.FilteredPaletteItems.Count == 0) return;

        if (e.Key == Key.Down || e.Key == Key.Up)
        {
            var currentIndex = vm.SelectedPaletteItem is not null
                ? vm.FilteredPaletteItems.IndexOf(vm.SelectedPaletteItem)
                : -1;
            var nextIndex = e.Key == Key.Down
                ? (currentIndex + 1) % vm.FilteredPaletteItems.Count
                : (currentIndex <= 0 ? vm.FilteredPaletteItems.Count - 1 : currentIndex - 1);
            vm.SelectedPaletteItem = vm.FilteredPaletteItems[nextIndex];
            e.Handled = true;
            return;
        }

        if (e.Key == Key.Enter)
        {
            var target = vm.SelectedPaletteItem ?? vm.FilteredPaletteItems[0];
            vm.ExecutePaletteItemCommand.Execute(target);
            e.Handled = true;
        }
    }

    private void OnPaletteBackdropPressed(object? sender, PointerPressedEventArgs e)
    {
        if (DataContext is MainViewModel vm)
        {
            vm.CloseCommandPaletteCommand.Execute(null);
        }
    }

    private static void OnPaletteModalPressed(object? sender, PointerPressedEventArgs e) =>
        e.Handled = true;

    private void ShowToastMessage(string message, bool isError) =>
        ShowTypedToastNotification(new ToastNotification(
            message,
            isError ? ToastSeverity.Warning : ToastSeverity.Success));

    private void ShowTypedToastNotification(ToastNotification toast)
    {
        if (!_toastArmed || _toastManager is null || string.IsNullOrWhiteSpace(toast.Message)) return;
        var notificationType = toast.Severity switch
        {
            ToastSeverity.Success => NotificationType.Success,
            ToastSeverity.Warning => NotificationType.Warning,
            ToastSeverity.Error => NotificationType.Error,
            _ => NotificationType.Information
        };

        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var title = toast.Severity switch
                {
                    ToastSeverity.Success => "Done",
                    ToastSeverity.Warning => "Heads up",
                    ToastSeverity.Error => "Action failed",
                    _ => "LocalGuard"
                };
                _toastManager.Show(new Ursa.Controls.Notification(
                    title,
                    toast.Message,
                    notificationType,
                    toast.Severity == ToastSeverity.Error ? TimeSpan.FromSeconds(6) : TimeSpan.FromSeconds(4)));
            }
            catch (Exception ex)
            {
                RunContext.Log.Warn("Window", $"A message could not be shown: {toast.Message}", ex);
            }
        });
    }

    /// <summary>Only when the person closes the window. When Windows shuts down or LocalGuard ends, it must not stand in the way.</summary>
    internal static bool GoesToTray(WindowCloseReason reason, bool keepsRunning) => keepsRunning && reason == WindowCloseReason.WindowClosing;

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (DataContext is MainViewModel vm && GoesToTray(e.CloseReason, vm.Settings.MinimizeToTray))
        {
            e.Cancel = true;
            Hide();
        }
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _freshnessTimer?.Stop();
        _freshnessTimer = null;
        _elapsedTimer?.Stop();
        _elapsedTimer = null;
        if (_currentVm is not null)
        {
            _currentVm.PropertyChanged -= OnViewModelPropertyChanged;
            _currentVm = null;
        }
    }

    private Task<bool> ShowConfirmActionAsync(
        string actionTitle,
        string target,
        SafetyClassification safety,
        string reason) =>
        ShowConfirmActionSpecAsync(ActionConfirmationSpec.FromBasic(actionTitle, target, safety, reason));

    private Task<bool> ShowConfirmActionSpecAsync(ActionConfirmationSpec spec) =>
        Dispatcher.UIThread.InvokeAsync(async () =>
        {
            if (!IsVisible || WindowState == WindowState.Minimized)
            {
                Show();
                WindowState = WindowState.Normal;
                Activate();
            }

            var dialog = new ConfirmActionDialog(spec);
            var result = await dialog.ShowDialog<bool?>(this);
            return result == true;
        });
}
