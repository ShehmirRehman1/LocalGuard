using System.Collections.ObjectModel;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using LocalGuard.App.ViewModels;

namespace LocalGuard.App.Views;

/// <summary>Short messages at the bottom of the window. They go away by themselves or with a click.</summary>
public sealed partial class MessageStack : UserControl
{
    private const int Most = 2;
    private readonly ObservableCollection<ToastNotification> _messages = [];

    public MessageStack()
    {
        InitializeComponent();
        List.ItemsSource = _messages;
    }

    public void Show(ToastNotification message)
    {
        _messages.Remove(message); // the same words twice say no more than once
        while (_messages.Count >= Most) _messages.RemoveAt(0);
        _messages.Add(message);
        DispatcherTimer.RunOnce(() => Remove(message), TimeToRead(message));
    }

    /// <summary>A long message or a problem stays longer.</summary>
    internal static TimeSpan TimeToRead(ToastNotification message) =>
        TimeSpan.FromSeconds(Math.Clamp(message.Message.Length / 14.0, message.Severity is ToastSeverity.Error or ToastSeverity.Warning ? 7 : 4, 14));

    private void OnClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ToastNotification message }) Remove(message);
    }

    // By reference, so the timer of an older message with the same words does not end a newer one
    private void Remove(ToastNotification message)
    {
        for (var i = _messages.Count - 1; i >= 0; i--)
        {
            if (ReferenceEquals(_messages[i], message)) _messages.RemoveAt(i);
        }
    }
}
